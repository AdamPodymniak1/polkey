#![cfg(target_os = "linux")]

use polkey_core::ctaphid::REPORT;
use polkey_core::uhid::{create_event, input_event, output_report};

#[test]
fn events_follow_the_kernel_layout() {
    let create = create_event();
    assert_eq!(u32::from_ne_bytes(create[..4].try_into().unwrap()), 11);
    assert_eq!(create.len(), 4 + 276 + 34);
    assert_eq!(u16::from_ne_bytes(create[260..262].try_into().unwrap()), 34);
    assert_eq!(&create[280..283], &[0x06, 0xd0, 0xf1]);
    let report = [7u8; REPORT];
    let input = input_event(&report);
    assert_eq!(u32::from_ne_bytes(input[..4].try_into().unwrap()), 12);
    assert_eq!(u16::from_ne_bytes(input[4..6].try_into().unwrap()), 64);
    assert_eq!(&input[6..], &report);
}

#[test]
fn output_reports_are_recognised() {
    let mut event = vec![0u8; 4380];
    event[..4].copy_from_slice(&6u32.to_ne_bytes());
    event[4..69].copy_from_slice(&{
        let mut data = [9u8; 65];
        data[0] = 0;
        data
    });
    event[4100..4102].copy_from_slice(&65u16.to_ne_bytes());
    assert_eq!(output_report(&event), Some(vec![9; 64]));
    event[4100..4102].copy_from_slice(&64u16.to_ne_bytes());
    assert_eq!(output_report(&event).map(|data| data.len()), Some(64));
    event[4100..4102].copy_from_slice(&12u16.to_ne_bytes());
    assert_eq!(output_report(&event), None);
    event[..4].copy_from_slice(&4u32.to_ne_bytes());
    assert_eq!(output_report(&event), None);
    assert_eq!(output_report(&[6, 0, 0, 0]), None);
}
