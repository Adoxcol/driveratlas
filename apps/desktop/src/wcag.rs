/// W3C WCAG 2.0 relative luminance and contrast ratio verification helpers.
/// Ensures all Material 3 theme color pairs maintain AA (>= 4.5:1) / AAA (>= 7.0:1) readability.
#[cfg(test)]
pub mod tests {
    fn channel_luminance(c: u8) -> f64 {
        let srgb = (c as f64) / 255.0;
        if srgb <= 0.03928 {
            srgb / 12.92
        } else {
            ((srgb + 0.055) / 1.055).powf(2.4)
        }
    }

    fn relative_luminance(hex: u32) -> f64 {
        let r = ((hex >> 16) & 0xFF) as u8;
        let g = ((hex >> 8) & 0xFF) as u8;
        let b = (hex & 0xFF) as u8;
        0.2126 * channel_luminance(r)
            + 0.7152 * channel_luminance(g)
            + 0.0722 * channel_luminance(b)
    }

    fn contrast_ratio(fg: u32, bg: u32) -> f64 {
        let l1 = relative_luminance(fg);
        let l2 = relative_luminance(bg);
        let (bright, dark) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
        (bright + 0.05) / (dark + 0.05)
    }

    fn assert_min_contrast(name: &str, fg: u32, bg: u32, min_ratio: f64) {
        let ratio = contrast_ratio(fg, bg);
        assert!(
            ratio >= min_ratio,
            "WCAG contrast failed for {name}: #{fg:06X} on #{bg:06X} = {ratio:.2}:1 (expected >= {min_ratio:.1}:1)"
        );
    }

    #[test]
    fn dark_theme_meets_wcag_aa_and_aaa() {
        // Primary & secondary text on surfaces (AAA >= 7.0:1)
        assert_min_contrast("dark primary on surface", 0xF1F3F6, 0x0F1115, 7.0);
        assert_min_contrast("dark primary on container", 0xF1F3F6, 0x1C2028, 7.0);
        assert_min_contrast("dark primary on selected", 0xF1F3F6, 0x1E3252, 7.0);
        assert_min_contrast("dark variant on container", 0xB8C0CC, 0x1C2028, 7.0);
        assert_min_contrast("dark variant on rail", 0xB8C0CC, 0x161920, 7.0);
        assert_min_contrast("dark active nav", 0xD7E6FF, 0x1B355C, 7.0);

        // Status pills (AAA >= 7.0:1)
        assert_min_contrast("dark green pill", 0x9AE6B4, 0x123320, 7.0);
        assert_min_contrast("dark amber pill", 0xFDE68A, 0x38250A, 7.0);
        assert_min_contrast("dark red pill", 0xFCA5A5, 0x3D1518, 7.0);
        assert_min_contrast("dark grey pill", 0xD1D5DB, 0x272C36, 7.0);

        // Focus ring UI component contrast (>= 3.0:1)
        assert_min_contrast("dark focus ring", 0xA8C7FA, 0x1C2028, 3.0);
    }

    #[test]
    fn light_theme_meets_wcag_aa_and_aaa() {
        // Primary & secondary text on surfaces (AAA >= 7.0:1)
        assert_min_contrast("light primary on surface", 0x111418, 0xF4F6F9, 7.0);
        assert_min_contrast("light primary on container", 0x111418, 0xFFFFFF, 7.0);
        assert_min_contrast("light primary on selected", 0x111418, 0xDCE8FC, 7.0);
        assert_min_contrast("light variant on container", 0x444B57, 0xFFFFFF, 7.0);
        assert_min_contrast("light variant on rail", 0x444B57, 0xECEFF4, 7.0);
        assert_min_contrast("light active nav", 0x041E49, 0xD3E3FD, 7.0);

        // Status pills (AAA >= 7.0:1)
        assert_min_contrast("light green pill", 0x0F5132, 0xE1F5E8, 7.0);
        assert_min_contrast("light amber pill", 0x78350F, 0xFEF3C7, 7.0);
        assert_min_contrast("light red pill", 0x7F1D1D, 0xFEE2E2, 7.0);
        assert_min_contrast("light grey pill", 0x1F2937, 0xE5E7EB, 7.0);

        // Focus ring UI component contrast (>= 3.0:1)
        assert_min_contrast("light focus ring", 0x0B57D0, 0xFFFFFF, 3.0);
    }
}
