//! Windows Hello(指纹 / 人脸 / PIN)验证。
//!
//! 两个关键点,都是踩过坑的:
//!
//! 1. 桌面程序必须用 **`IUserConsentVerifierInterop::RequestVerificationForWindowAsync`**
//!    并传入自己的窗口句柄 —— 否则验证框没有属主,不会被激活,得用鼠标点一下切过去。
//! 2. 这个调用**必须在能泵消息的 UI 线程(STA)上发起**。放到后台线程会死锁:
//!    它内部要等对话框的消息,而后台线程永远不会泵消息。
//!
//! 所以这里的设计是:UI 线程**发起**(立即返回一个异步对象),再用定时器**轮询**结果,
//! 全程不阻塞消息循环。

use std::cell::RefCell;
use std::sync::atomic::{AtomicU8, Ordering};

use windows::core::{factory, HSTRING};
use windows::Security::Credentials::UI::{
    UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
};
use windows::Win32::Foundation::HWND;
use windows::Win32::System::Com::{CoInitializeEx, COINIT_MULTITHREADED};
use windows::Win32::System::WinRT::IUserConsentVerifierInterop;
use windows_future::{AsyncStatus, IAsyncOperation};

thread_local! {
    /// 正在等待结果的验证请求。只在 UI 线程上访问。
    static PENDING: RefCell<Option<IAsyncOperation<UserConsentVerificationResult>>> =
        const { RefCell::new(None) };
}

/// 可用性检测结果:0 = 未出结果,1 = 可用,2 = 不可用,3 = 探测中,4 = 超时(可重试)。
static AVAILABILITY: AtomicU8 = AtomicU8::new(0);

/// 发起后台可用性检测,立即返回(超时后允许下次调用重试)。
///
/// 检测要问系统、可能要几百毫秒,绝不能放在 UI 线程上等 —— 否则窗口创建和
/// 打开设置都会卡住。结果经 [`availability`] 读取,就绪后由界面刷新。
pub fn probe_availability() {
    let cur = AVAILABILITY.load(Ordering::Relaxed);
    if matches!(cur, 1..=3) {
        return;
    }
    if AVAILABILITY
        .compare_exchange(cur, 3, Ordering::SeqCst, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    std::thread::spawn(|| {
        let next = match check_availability() {
            Some(true) => 1,
            Some(false) => 2,
            None => 4,
        };
        AVAILABILITY.store(next, Ordering::Relaxed);
    });
}

/// 已知的可用性;`None` 表示检测还没出结果。
pub fn availability() -> Option<bool> {
    match AVAILABILITY.load(Ordering::Relaxed) {
        1 => Some(true),
        2 => Some(false),
        _ => None,
    }
}

/// 检测是否已经**超时**(状态 4)——超时可以重探;仍在探测中(0/3)则继续等。
pub fn probe_timed_out() -> bool {
    AVAILABILITY.load(Ordering::Relaxed) == 4
}

/// 在后台线程上真正去问系统(不弹界面)。返回 `None` 表示超时。
fn check_availability() -> Option<bool> {
    unsafe {
        let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
    }
    let op = match UserConsentVerifier::CheckAvailabilityAsync() {
        Ok(op) => op,
        Err(_) => return Some(false),
    };
    // 冷启动时首次激活 WinRT 组件可能超过 1 秒:放宽到 30 秒,避免一次慢启动
    // 就让 Windows Hello 整个会话被误判成不可用。
    for _ in 0..1200 {
        match op.Status() {
            Ok(AsyncStatus::Completed) => {
                return Some(
                    op.GetResults()
                        .map(|a| a == UserConsentVerifierAvailability::Available)
                        .unwrap_or(false),
                );
            }
            Ok(AsyncStatus::Error) | Ok(AsyncStatus::Canceled) => return Some(false),
            _ => std::thread::sleep(std::time::Duration::from_millis(25)),
        }
    }
    let _ = op.Cancel();
    None
}

/// 取消当前正在进行的验证请求并清空挂起状态。**必须在 UI 线程调用**。
pub fn cancel() {
    let old = PENDING.with(|slot| slot.borrow_mut().take());
    if let Some(op) = old {
        let _ = op.Cancel();
    }
}

/// 发起验证请求。**必须在 UI 线程调用**;成功发起返回 true(界面由系统弹出)。
pub fn request(owner: HWND, message: &str) -> bool {
    cancel();
    let text = HSTRING::from(message);

    let Ok(interop) = factory::<UserConsentVerifier, IUserConsentVerifierInterop>() else {
        return false;
    };

    let started: Result<IAsyncOperation<UserConsentVerificationResult>, _> =
        unsafe { interop.RequestVerificationForWindowAsync(owner, &text) };

    match started {
        Ok(operation) => {
            PENDING.with(|slot| *slot.borrow_mut() = Some(operation));
            true
        }
        Err(_) => false,
    }
}

/// 轮询验证结果。`None` 表示还没结束;`Some(true/false)` 表示已有结论。
///
/// 在 UI 线程的定时器里调用。
pub fn poll() -> Option<bool> {
    // 先把异步对象克隆出来,释放 RefCell 借用后再调用 WinRT COM 方法,
    // 防止 STA 消息泵重入导致 RefCell panic。
    let operation = PENDING.with(|slot| slot.borrow().clone())?;

    match operation.Status() {
        Ok(AsyncStatus::Completed) => {
            let verified = operation
                .GetResults()
                .map(|r| r == UserConsentVerificationResult::Verified)
                .unwrap_or(false);
            PENDING.with(|slot| *slot.borrow_mut() = None);
            Some(verified)
        }
        Ok(AsyncStatus::Error) | Ok(AsyncStatus::Canceled) => {
            PENDING.with(|slot| *slot.borrow_mut() = None);
            Some(false)
        }
        // 读状态本身失败时不能一直返回 None:否则定时器每 150ms 无限轮询,
        // 界面永远停在「等待 Windows Hello 验证…」。按验证失败收尾。
        Err(_) => {
            PENDING.with(|slot| *slot.borrow_mut() = None);
            Some(false)
        }
        _ => None,
    }
}
