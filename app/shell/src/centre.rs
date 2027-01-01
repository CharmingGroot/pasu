//! The notification center of macOS.

use std::ptr::NonNull;
use std::sync::mpsc;
use std::time::Duration;

use block2::{DynBlock, RcBlock};
use objc2::rc::Retained;
use objc2::runtime::{NSObject, NSObjectProtocol, ProtocolObject};
use objc2::{define_class, msg_send, AnyThread, DefinedClass};
use objc2_foundation::{NSActivityOptions, NSArray, NSBundle, NSProcessInfo, NSString};
use objc2_user_notifications::{
    UNAuthorizationOptions, UNAuthorizationStatus, UNMutableNotificationContent, UNNotification,
    UNNotificationPresentationOptions, UNNotificationRequest, UNNotificationResponse,
    UNNotificationSettings, UNNotificationSound, UNUserNotificationCenter,
    UNUserNotificationCenterDelegate,
};
use tauri::{AppHandle, Manager};

use crate::notice::{Notice, Notices, Permission};
use crate::server::Problem;

const SETTINGS: &str =
    "x-apple.systempreferences:com.apple.Notifications-Settings.extension?id=io.pasu.app";
const PATIENCE: Duration = Duration::from_secs(2);

define_class!(
    // SAFETY: NSObject can be subclassed without more, and nothing is dropped
    // by hand.
    #[unsafe(super(NSObject))]
    #[ivars = AppHandle]
    struct Delegate;

    unsafe impl NSObjectProtocol for Delegate {}

    unsafe impl UNUserNotificationCenterDelegate for Delegate {
        /// Without this, nothing is shown while the window is in front, on
        /// whatever page it is.
        #[unsafe(method(userNotificationCenter:willPresentNotification:withCompletionHandler:))]
        fn shows(
            &self,
            _: &UNUserNotificationCenter,
            _: &UNNotification,
            done: &DynBlock<dyn Fn(UNNotificationPresentationOptions)>,
        ) {
            let how = UNNotificationPresentationOptions::Banner
                | UNNotificationPresentationOptions::List
                | UNNotificationPresentationOptions::Sound;
            done.call((how,));
        }

        #[unsafe(method(userNotificationCenter:didReceiveNotificationResponse:withCompletionHandler:))]
        fn pressed(
            &self,
            _: &UNUserNotificationCenter,
            response: &UNNotificationResponse,
            done: &DynBlock<dyn Fn()>,
        ) {
            let content = response.notification().request().content();
            let target = content
                .targetContentIdentifier()
                .and_then(|text| serde_json::from_str(&text.to_string()).ok());
            let app = self.ivars();
            if let Some(target) = target {
                app.state::<Notices>().open(target);
            }
            crate::menu::open_window(app);
            crate::menu::tell(app, "opened");
            done.call(());
        }
    }
);

fn known() -> bool {
    // The center ends a program that is not in a bundle.
    NSBundle::mainBundle().bundleIdentifier().is_some()
}

/// Has to run before the app has finished its start, or a press that started
/// it is lost. Returns whether there is a notification center.
pub fn start(app: &AppHandle) -> bool {
    if !known() {
        return false;
    }
    let delegate = Delegate::alloc().set_ivars(app.clone());
    // SAFETY: `init` of NSObject takes nothing and returns the object.
    let delegate: Retained<Delegate> = unsafe { msg_send![super(delegate), init] };
    UNUserNotificationCenter::currentNotificationCenter()
        .setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
    // The center does not keep it.
    std::mem::forget(delegate);
    // The system slows down an app without a window until it asks the server
    // minutes late. The Mac still sleeps.
    let activity = NSProcessInfo::processInfo().beginActivityWithOptions_reason(
        NSActivityOptions::UserInitiatedAllowingIdleSystemSleep,
        &NSString::from_str("alerts of the server"),
    );
    std::mem::forget(activity);
    true
}

pub fn permission() -> Permission {
    if !known() {
        return Permission::None;
    }
    let (send, answer) = mpsc::channel();
    let block = RcBlock::new(move |settings: NonNull<UNNotificationSettings>| {
        // SAFETY: the system passes settings that live during the call.
        let status = unsafe { settings.as_ref() }.authorizationStatus();
        let _ = send.send(status);
    });
    UNUserNotificationCenter::currentNotificationCenter()
        .getNotificationSettingsWithCompletionHandler(&block);
    match answer.recv_timeout(PATIENCE) {
        Ok(UNAuthorizationStatus::NotDetermined) => Permission::Unasked,
        Ok(UNAuthorizationStatus::Denied) | Err(_) => Permission::Denied,
        Ok(_) => Permission::Allowed,
    }
}

/// The system asks the person, only the first time.
pub fn ask() {
    let block = RcBlock::new(|_, _| {});
    UNUserNotificationCenter::currentNotificationCenter()
        .requestAuthorizationWithOptions_completionHandler(
            UNAuthorizationOptions::Alert | UNAuthorizationOptions::Sound,
            &block,
        );
}

/// Asks, or opens the settings of the system when a person already answered.
pub fn permit() -> Result<(), Problem> {
    if permission() == Permission::Unasked {
        ask();
        return Ok(());
    }
    let opened = std::process::Command::new("/usr/bin/open")
        .arg(SETTINGS)
        .status();
    match opened {
        Ok(status) if status.success() => Ok(()),
        _ => Err(Problem::Failed),
    }
}

pub fn show(notice: &Notice) {
    let content = UNMutableNotificationContent::new();
    content.setTitle(&NSString::from_str(&notice.title));
    content.setBody(&NSString::from_str(&notice.body));
    if notice.loud {
        content.setSound(Some(&UNNotificationSound::defaultSound()));
    }
    if let Ok(target) = serde_json::to_string(&notice.target) {
        content.setTargetContentIdentifier(Some(&NSString::from_str(&target)));
    }
    let request = UNNotificationRequest::requestWithIdentifier_content_trigger(
        &NSString::from_str(&notice.id),
        &content,
        None,
    );
    UNUserNotificationCenter::currentNotificationCenter()
        .addNotificationRequest_withCompletionHandler(&request, None);
}

pub fn remove(id: &str) {
    let ids = NSArray::from_retained_slice(&[NSString::from_str(id)]);
    UNUserNotificationCenter::currentNotificationCenter()
        .removeDeliveredNotificationsWithIdentifiers(&ids);
}
