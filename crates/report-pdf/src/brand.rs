//! Everything about the PDF's look that marketing may want to change: the
//! logo, the names, the colours, the fonts and the paper size. Nothing else in
//! this crate hard-codes any of it.
//!
//! The colours follow the sage palette of the app (`--em-*` in
//! `crates/ui/src/styles/mobile.css`), turned around for white paper.

/// An sRGB colour.
pub type Rgb = [u8; 3];

// --- Names -----------------------------------------------------------------

/// Shown next to the logo in the header of the first page.
pub const PRODUCT_NAME: &str = "Strike48 Pick";
/// Shown at the bottom left of every page.
pub const FOOTER_TEXT: &str = "Made with Pick by Strike48";
/// Start of the saved file's name, and the "creator" in the PDF's properties.
pub const SHORT_NAME: &str = "Pick";

// --- Logo ------------------------------------------------------------------

/// The S badge, the same file the app shows. Drawn as outlines on a rounded
/// square. `logo.rs` reads one stroked `<path>` with absolute `M`, `L`, `C` and
/// `Z` commands; a test fails if a replacement logo needs more than that.
pub const LOGO_SVG: &str = include_str!("../../ui/src/assets/icons/strike48-s-badge.svg");
/// The rounded square behind the logo (`--em-brand`).
pub const LOGO_BACKGROUND: Rgb = [0x9c, 0xbf, 0xae];
/// The logo's line colour (`--em-on-primary`).
pub const LOGO_INK: Rgb = [0x17, 0x20, 0x1b];

// --- Colours ---------------------------------------------------------------

/// The band across the top of each page.
pub const HEADER_BACKGROUND: Rgb = [0x17, 0x20, 0x1b];
/// Text on that band (`--em-text`).
pub const HEADER_INK: Rgb = [0xe9, 0xee, 0xeb];
/// Body text.
pub const INK: Rgb = [0x17, 0x20, 0x1b];
/// Less important text: the footer, notes under a map.
pub const INK_MUTED: Rgb = [0x53, 0x60, 0x59];
/// Hairlines between table rows and above the footer.
pub const RULE: Rgb = [0xc9, 0xd3, 0xcd];
/// Background of code blocks and of a group of devices on the map.
pub const PANEL: Rgb = [0xf3, 0xf6, 0xf4];
/// A device on the map with nothing wrong.
pub const NODE_FILL: Rgb = [0xea, 0xf1, 0xed];
/// Outline of such a device, and the lines between devices.
pub const NODE_LINE: Rgb = [0x8a, 0x9a, 0x91];

/// The verdict dot and other status marks.
pub const STATUS_RED: Rgb = [0xd9, 0x30, 0x25];
pub const STATUS_ORANGE: Rgb = [0xe8, 0x71, 0x0a];
pub const STATUS_AMBER: Rgb = [0xf2, 0xa9, 0x1c];
pub const STATUS_GREEN: Rgb = [0x3f, 0x9a, 0x6c];
pub const STATUS_BLUE: Rgb = [0x3b, 0x6f, 0xb5];
pub const STATUS_GREY: Rgb = [0x9a, 0xa5, 0x9f];

// --- Fonts -----------------------------------------------------------------

/// Built into the program so the PDF looks the same on every computer. IBM
/// Plex, SIL Open Font License 1.1 (`fonts/OFL.txt`).
pub const FONT_REGULAR: &[u8] = include_bytes!("../fonts/IBMPlexSans-Regular.ttf");
pub const FONT_BOLD: &[u8] = include_bytes!("../fonts/IBMPlexSans-SemiBold.ttf");
pub const FONT_MONO: &[u8] = include_bytes!("../fonts/IBMPlexMono-Regular.ttf");

// --- Paper -----------------------------------------------------------------

/// US Letter, in points.
pub const PAGE_WIDTH: f32 = 612.0;
pub const PAGE_HEIGHT: f32 = 792.0;
/// Left and right margin.
pub const MARGIN: f32 = 48.0;
