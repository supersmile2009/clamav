#![allow(dead_code)]
pub const M_META: u16 = 0xff00;
pub const M_WILD: u16 = 0x0f00;
pub const M_CHAR: u16 = 0x0000;
pub const M_NOCASE: u16 = 0x1000;
pub const M_IGNORE: u16 = 0x0100;
pub const M_SPECIAL: u16 = 0x0200;
pub const M_NIB_HI: u16 = 0x0300;
pub const M_NIB_LO: u16 = 0x0400;

pub const OPT_NOCASE: u8 = 0x01;
pub const OPT_FULLWORD: u8 = 0x02;
pub const OPT_WIDE: u8 = 0x04;
pub const OPT_ASCII: u8 = 0x08;

pub const SP_ALT_CHAR: u8 = 1;
pub const SP_ALT_STR_FIXED: u8 = 2;
pub const SP_ALT_STR: u8 = 3;
pub const SP_LINE: u8 = 4;
pub const SP_BOUNDARY: u8 = 5;
pub const SP_WORD: u8 = 6;

pub const B_LEFT: u16 = 0x0001;
pub const B_LEFT_NEG: u16 = 0x0002;
pub const B_RIGHT: u16 = 0x0004;
pub const B_RIGHT_NEG: u16 = 0x0008;
pub const L_LEFT: u16 = 0x0010;
pub const L_LEFT_NEG: u16 = 0x0020;
pub const L_RIGHT: u16 = 0x0040;
pub const L_RIGHT_NEG: u16 = 0x0080;
pub const W_LEFT: u16 = 0x0100;
pub const W_LEFT_NEG: u16 = 0x0200;
pub const W_RIGHT: u16 = 0x0400;
pub const W_RIGHT_NEG: u16 = 0x0800;

pub const OFF_ANY: u32 = 0xffffffff;
pub const OFF_NONE: u32 = 0xfffffffe;
pub const OFF_ABSOLUTE: u32 = 1;
pub const OFF_EOF_MINUS: u32 = 2;
pub const OFF_EP_PLUS: u32 = 3;
pub const OFF_EP_MINUS: u32 = 4;
pub const OFF_SL_PLUS: u32 = 5;
pub const OFF_SX_PLUS: u32 = 6;
pub const OFF_VERSION: u32 = 7;
pub const OFF_MACRO: u32 = 8;
pub const OFF_SE: u32 = 9;


#[inline]
pub fn nocase(b: u8) -> u8 {
    b.to_ascii_lowercase()
}
