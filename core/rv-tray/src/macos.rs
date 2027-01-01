use std::cell::RefCell;
use std::ffi::c_void;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};

use objc2::rc::Retained;
use objc2::runtime::{AnyObject, ProtocolObject};
use objc2::{DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, sel};
use objc2_app_kit::{
    NSApplication, NSApplicationDidFinishLaunchingNotification, NSApplicationWillFinishLaunchingNotification, NSBezierPath, NSColor,
    NSControlStateValueOn, NSEventMask, NSEventModifierFlags, NSEventType, NSImage, NSLineCapStyle, NSLineJoinStyle, NSMenu,
    NSMenuDelegate, NSMenuItem, NSStatusBar, NSStatusItem, NSVariableStatusItemLength,
};
use objc2_foundation::{
    NSAppleEventDescriptor, NSAppleEventManager, NSNotification, NSNotificationCenter, NSObject, NSObjectProtocol, NSPoint, NSRect, NSSize,
    NSString,
};

use crate::{Event, Icons, Shared};

const LOGO: [f64; 86] = [
    310.3, 540.6, 321.7, 539.8, 333.2, 539.0, 344.7, 538.2, 391.0, 535.0, 433.0, 565.1, 444.9, 610.0, 456.8, 654.8, 435.1, 701.8, 393.3,
    721.8, 384.3, 726.1, 375.4, 730.4, 366.5, 734.7, 337.4, 748.6, 321.8, 780.8, 329.0, 812.3, 336.1, 843.7, 364.1, 866.0, 396.3, 866.0,
    467.7, 866.0, 539.0, 866.0, 610.4, 866.0, 657.2, 866.0, 699.5, 838.2, 718.1, 795.3, 736.7, 752.3, 728.0, 702.4, 696.0, 668.3, 691.4,
    663.4, 686.8, 658.5, 682.2, 653.5, 657.2, 626.9, 653.6, 586.6, 673.5, 555.9, 678.0, 549.1, 682.4, 542.2, 686.9, 535.4, 736.3, 459.2,
    731.4, 360.0, 674.7, 289.1, 618.0, 218.2, 522.2, 191.6, 437.1, 223.1,
];
const TAIL: [f64; 6] = [352.0, 254.7, 296.6, 337.2, 299.8, 428.0];
const SIDE: f64 = 18.0;

const fn code(s: &[u8; 4]) -> u32 {
    u32::from_be_bytes(*s)
}

pub enum Turn {
    Wake,
    Close,
}

pub struct Link(Sender<Turn>);

impl Link {
    pub fn wake(&self) {
        let _ = self.0.send(Turn::Wake);
    }

    pub fn close(&self) {
        let _ = self.0.send(Turn::Close);
    }
}

pub fn link() -> std::io::Result<(Link, Receiver<Turn>)> {
    let (to, from) = channel();
    Ok((Link(to), from))
}

thread_local! {
    static BAR: RefCell<Option<Retained<Bar>>> = const { RefCell::new(None) };
}

unsafe extern "C" {
    static _dispatch_main_q: c_void;
    fn dispatch_async_f(queue: *const c_void, context: *mut c_void, work: unsafe extern "C" fn(*mut c_void));
}

type Job = Box<dyn FnOnce(MainThreadMarker) + Send>;

fn main(job: Job) {
    unsafe extern "C" fn call(job: *mut c_void) {
        let job = unsafe { Box::from_raw(job.cast::<Job>()) };
        if let Some(on) = MainThreadMarker::new() {
            job(on);
        }
    }
    unsafe { dispatch_async_f(&raw const _dispatch_main_q, Box::into_raw(Box::new(job)).cast(), call) };
}

pub fn run(shared: &Arc<Shared>, _: Icons, turns: Receiver<Turn>) {
    let own = shared.clone();
    main(Box::new(move |on| {
        let bar = Bar::new(own, on);
        bar.show();
        (bar.ivars().shared.event)(Event::Ready(true));
        BAR.with(|b| *b.borrow_mut() = Some(bar));
    }));
    while let Ok(Turn::Wake) = turns.recv() {
        main(Box::new(|_| BAR.with(|b| b.borrow().iter().for_each(|b| b.show()))));
    }
    main(Box::new(|_| {
        if let Some(b) = BAR.with(|b| b.borrow_mut().take()) {
            NSStatusBar::systemStatusBar().removeStatusItem(&b.ivars().item);
        }
    }));
}

pub fn anchor() -> *const c_void {
    let button = |b: &Retained<Bar>| b.ivars().item.button(b.mtm()).map(|b| Retained::as_ptr(&b).cast());
    BAR.with(|b| b.borrow().as_ref().and_then(button)).unwrap_or_default()
}

pub fn menu() {
    let bar = BAR.with(|b| b.borrow().clone());
    bar.iter().for_each(|b| b.drop_down());
}

fn mark() -> Retained<NSImage> {
    let draw = block2::RcBlock::new(|_: NSRect| {
        let k = SIDE / 760.0;
        let at = |x: f64, y: f64| NSPoint::new(SIDE / 2.0 + (x - 516.0) * k, SIDE / 2.0 + (y - 538.0) * k);
        let p = NSBezierPath::bezierPath();
        p.moveToPoint(at(LOGO[0], LOGO[1]));
        for c in LOGO[2..].chunks_exact(6).chain([TAIL.as_slice()]) {
            p.curveToPoint_controlPoint1_controlPoint2(at(c[4], c[5]), at(c[0], c[1]), at(c[2], c[3]));
        }
        p.setLineWidth(1.9);
        p.setLineCapStyle(NSLineCapStyle::Round);
        p.setLineJoinStyle(NSLineJoinStyle::Round);
        NSColor::blackColor().set();
        p.stroke();
        true.into()
    });
    let image = NSImage::imageWithSize_flipped_drawingHandler(NSSize::new(SIDE, SIDE), true, &draw);
    image.setTemplate(true);
    image
}

struct Own {
    shared: Arc<Shared>,
    item: Retained<NSStatusItem>,
    menu: Retained<NSMenu>,
}

define_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = Own]
    struct Bar;

    unsafe impl NSObjectProtocol for Bar {}

    unsafe impl NSMenuDelegate for Bar {
        #[unsafe(method(menuNeedsUpdate:))]
        fn fill(&self, menu: &NSMenu) {
            self.build(menu);
        }
    }

    impl Bar {
        #[unsafe(method(press:))]
        fn press(&self, _: Option<&AnyObject>) {
            let event = NSApplication::sharedApplication(self.mtm()).currentEvent();
            if event.is_some_and(|e| e.r#type() == NSEventType::RightMouseUp || e.modifierFlags().contains(NSEventModifierFlags::Control)) {
                self.drop_down();
            } else {
                self.tell(Event::Peek(0, 0));
            }
        }

        #[unsafe(method(toggle:))]
        fn toggle(&self, _: Option<&AnyObject>) {
            self.tell(Event::Toggle);
        }

        #[unsafe(method(open:))]
        fn open(&self, _: Option<&AnyObject>) {
            self.tell(Event::Open);
        }

        #[unsafe(method(quit:))]
        fn quit(&self, _: Option<&AnyObject>) {
            self.tell(Event::Quit);
        }

        #[unsafe(method(server:))]
        fn server(&self, from: &NSMenuItem) {
            if let Some(id) = from.representedObject().and_then(|o| o.downcast::<NSString>().ok()) {
                self.tell(Event::Server(id.to_string()));
            }
        }

        #[unsafe(method(launching:))]
        fn launching(&self, _: &NSNotification) {
            self.listen();
        }

        #[unsafe(method(launched:))]
        fn launched(&self, _: &NSNotification) {
            self.adopt();
        }

        #[unsafe(method(leave:reply:))]
        fn leave(&self, _: &NSAppleEventDescriptor, _: &NSAppleEventDescriptor) {
            self.tell(Event::Quit);
        }

        #[unsafe(method(reopen:reply:))]
        fn reopen(&self, _: &NSAppleEventDescriptor, _: &NSAppleEventDescriptor) {
            self.tell(Event::Open);
        }

        #[unsafe(method(link:reply:))]
        fn link(&self, event: &NSAppleEventDescriptor, _: &NSAppleEventDescriptor) {
            if let Some(url) = event.paramDescriptorForKeyword(code(b"----")).and_then(|d| d.stringValue()) {
                self.tell(Event::Link(url.to_string()));
            }
        }

        #[unsafe(method(files:reply:))]
        fn files(&self, event: &NSAppleEventDescriptor, _: &NSAppleEventDescriptor) {
            let Some(all) = event.paramDescriptorForKeyword(code(b"----")) else { return };
            let one = |d: &NSAppleEventDescriptor| d.coerceToDescriptorType(code(b"furl"))?.fileURLValue()?.path();
            let files: Vec<String> = match all.numberOfItems() {
                0 => one(&all).into_iter().map(|p| p.to_string()).collect(),
                n => (1..=n).filter_map(|i| one(&*all.descriptorAtIndex(i)?)).map(|p| p.to_string()).collect(),
            };
            files.into_iter().for_each(|f| self.tell(Event::File(f)));
        }
    }
);

impl Bar {
    fn new(shared: Arc<Shared>, on: MainThreadMarker) -> Retained<Bar> {
        let item = NSStatusBar::systemStatusBar().statusItemWithLength(NSVariableStatusItemLength);
        if let Some(b) = item.button(on) {
            b.setImage(Some(&mark()));
        }
        let menu = NSMenu::new(on);
        menu.setAutoenablesItems(false);
        let this = Bar::alloc(on).set_ivars(Own { shared, item, menu });
        let this: Retained<Bar> = unsafe { msg_send![super(this), init] };
        this.ivars().menu.setDelegate(Some(ProtocolObject::from_ref(&*this)));
        if let Some(b) = this.ivars().item.button(on) {
            unsafe {
                b.setTarget(Some(&this));
                b.setAction(Some(sel!(press:)));
            }
            b.sendActionOn(NSEventMask::LeftMouseUp | NSEventMask::RightMouseUp);
        }
        this.listen();
        let news = NSNotificationCenter::defaultCenter();
        unsafe {
            news.addObserver_selector_name_object(&this, sel!(launching:), Some(NSApplicationWillFinishLaunchingNotification), None);
            news.addObserver_selector_name_object(&this, sel!(launched:), Some(NSApplicationDidFinishLaunchingNotification), None);
        }
        this
    }

    fn listen(&self) {
        let m = NSAppleEventManager::sharedAppleEventManager();
        let set = |action, class: &[u8; 4], id: &[u8; 4]| unsafe {
            m.setEventHandler_andSelector_forEventClass_andEventID(self, action, code(class), code(id));
        };
        set(sel!(link:reply:), b"GURL", b"GURL");
        set(sel!(files:reply:), b"aevt", b"odoc");
        set(sel!(reopen:reply:), b"aevt", b"rapp");
        set(sel!(leave:reply:), b"aevt", b"quit");
    }

    fn adopt(&self) {
        let main = NSApplication::sharedApplication(self.mtm()).mainMenu();
        let own = main.and_then(|m| m.itemAtIndex(0)).and_then(|i| i.submenu());
        for i in own.iter().flat_map(|m| m.itemArray().to_vec()).filter(|i| i.action() == Some(sel!(terminate:))) {
            unsafe {
                i.setTarget(Some(self));
                i.setAction(Some(sel!(quit:)));
            }
        }
    }

    fn drop_down(&self) {
        let Own { item, menu, .. } = self.ivars();
        item.setMenu(Some(menu));
        if let Some(b) = item.button(self.mtm()) {
            unsafe { b.performClick(None) };
        }
        item.setMenu(None);
    }

    fn tell(&self, e: Event) {
        (self.ivars().shared.event)(e);
    }

    fn show(&self) {
        let s = self.ivars().shared.state().clone();
        if let Some(b) = self.ivars().item.button(self.mtm()) {
            b.setAppearsDisabled(!s.on);
            b.setToolTip(Some(&NSString::from_str(&format!("ryNet — {}", s.head()))));
        }
    }

    fn build(&self, menu: &NSMenu) {
        let on = self.mtm();
        let (s, words) = (self.ivars().shared.state().clone(), &self.ivars().shared.words);
        let item = |text: &str, action| {
            let i = NSMenuItem::new(on);
            i.setTitle(&NSString::from_str(text));
            unsafe {
                i.setTarget(Some(self));
                i.setAction(action);
            }
            i
        };
        menu.removeAllItems();
        let head = item(&s.head(), None);
        head.setEnabled(false);
        menu.addItem(&head);
        menu.addItem(&item(self.ivars().shared.toggle(&s), Some(sel!(toggle:))));
        if !s.servers.is_empty() {
            let (up, list) = (item(&words.servers, None), NSMenu::new(on));
            for (key, name) in &s.servers {
                let i = item(name, Some(sel!(server:)));
                unsafe { i.setRepresentedObject(Some(&NSString::from_str(key))) };
                if *key == s.current {
                    i.setState(NSControlStateValueOn);
                }
                list.addItem(&i);
            }
            up.setSubmenu(Some(&list));
            menu.addItem(&up);
        }
        menu.addItem(&NSMenuItem::separatorItem(on));
        menu.addItem(&item(&words.open, Some(sel!(open:))));
        menu.addItem(&item(&words.quit, Some(sel!(quit:))));
    }
}
