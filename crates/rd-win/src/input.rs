//! 把观看端发来的输入事件注入本机。

use rd_core::input::{InputEvent, MOUSE_LEFT, MOUSE_MIDDLE, MOUSE_RIGHT};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    INPUT, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYBD_EVENT_FLAGS, KEYEVENTF_KEYUP, MOUSEINPUT,
    MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN,
    MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP,
    MOUSEEVENTF_WHEEL, MOUSE_EVENT_FLAGS, SendInput, VIRTUAL_KEY,
};

pub fn inject(ev: &InputEvent) {
    if let InputEvent::Gamepad { buttons, lt, rt, lx, ly, rx, ry } = *ev {
        let state = crate::gamepad::PadState { buttons, lt, rt, lx, ly, rx, ry };
        if let Err(e) = crate::gamepad::apply(&state) {
            eprintln!("虚拟手柄: {e}");
        }
        return;
    }
    let mut input = INPUT::default();

    match *ev {
        InputEvent::MouseMoveAbs { x, y } => {
            input.r#type = INPUT_MOUSE;
            input.Anonymous.mi = MOUSEINPUT {
                dx: x as i32,
                dy: y as i32,
                mouseData: 0,
                dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE,
                time: 0,
                dwExtraInfo: 0,
            };
        }
        InputEvent::MouseButton { button, down } => {
            let flags: MOUSE_EVENT_FLAGS = match (button, down) {
                (MOUSE_LEFT, true) => MOUSEEVENTF_LEFTDOWN,
                (MOUSE_LEFT, false) => MOUSEEVENTF_LEFTUP,
                (MOUSE_RIGHT, true) => MOUSEEVENTF_RIGHTDOWN,
                (MOUSE_RIGHT, false) => MOUSEEVENTF_RIGHTUP,
                (MOUSE_MIDDLE, true) => MOUSEEVENTF_MIDDLEDOWN,
                (MOUSE_MIDDLE, false) => MOUSEEVENTF_MIDDLEUP,
                _ => return,
            };
            input.r#type = INPUT_MOUSE;
            input.Anonymous.mi = MOUSEINPUT {
                dx: 0,
                dy: 0,
                mouseData: 0,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            };
        }
        InputEvent::Wheel { delta } => {
            input.r#type = INPUT_MOUSE;
            input.Anonymous.mi = MOUSEINPUT {
                dx: 0,
                dy: 0,
                mouseData: delta as i32 as u32,
                dwFlags: MOUSEEVENTF_WHEEL,
                time: 0,
                dwExtraInfo: 0,
            };
        }
        InputEvent::Gamepad { .. } => {} // 上面已单独处理
        InputEvent::Key { vk, down } => {
            input.r#type = INPUT_KEYBOARD;
            input.Anonymous.ki = KEYBDINPUT {
                wVk: VIRTUAL_KEY(vk),
                wScan: 0,
                dwFlags: if down {
                    KEYBD_EVENT_FLAGS(0)
                } else {
                    KEYEVENTF_KEYUP
                },
                time: 0,
                dwExtraInfo: 0,
            };
        }
    }

    unsafe {
        SendInput(&[input], std::mem::size_of::<INPUT>() as i32);
    }
}
