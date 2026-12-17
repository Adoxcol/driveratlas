#[cfg(test)]
mod tests {
    const THEME: &str = include_str!("../ui/theme.slint");

    fn token(name: &str, dark: bool) -> u32 {
        let declaration = format!("out property <color> {name}:");
        let value = THEME
            .lines()
            .find_map(|line| line.trim().strip_prefix(&declaration))
            .unwrap_or_else(|| panic!("missing theme color {name}"));
        let colors: Vec<_> = value.split('#').skip(1).collect();
        let index = usize::from(!dark && colors.len() > 1);
        u32::from_str_radix(&colors[index][..6], 16).unwrap()
    }

    fn channel_luminance(c: u8) -> f64 {
        let srgb = f64::from(c) / 255.0;
        if srgb <= 0.03928 {
            srgb / 12.92
        } else {
            ((srgb + 0.055) / 1.055).powf(2.4)
        }
    }

    fn relative_luminance(hex: u32) -> f64 {
        0.2126 * channel_luminance((hex >> 16) as u8)
            + 0.7152 * channel_luminance((hex >> 8) as u8)
            + 0.0722 * channel_luminance(hex as u8)
    }

    fn assert_contrast(dark: bool, foreground: &str, background: &str, minimum: f64) {
        let fg = relative_luminance(token(foreground, dark));
        let bg = relative_luminance(token(background, dark));
        let ratio = (fg.max(bg) + 0.05) / (fg.min(bg) + 0.05);
        assert!(
            ratio >= minimum,
            "{foreground} on {background} (dark mode: {dark}): {ratio:.2}:1, expected {minimum:.1}:1"
        );
    }

    fn verify_theme(dark: bool) {
        for surface in [
            "surface",
            "surface-container",
            "surface-container-low",
            "surface-selected",
        ] {
            assert_contrast(dark, "on-surface", surface, 7.0);
            assert_contrast(dark, "on-surface-variant", surface, 7.0);
        }
        for status in ["green", "amber", "red", "grey"] {
            assert_contrast(
                dark,
                &format!("status-{status}-fg"),
                &format!("status-{status}-bg"),
                7.0,
            );
        }
        assert_contrast(dark, "rail-muted", "rail", 7.0);
        assert_contrast(dark, "rail-muted", "rail-hover", 7.0);
        assert_contrast(dark, "rail-text", "rail-current", 7.0);
        assert_contrast(dark, "on-primary", "primary", 7.0);
        assert_contrast(dark, "on-primary", "primary-hover", 7.0);
        assert_contrast(dark, "focus-ring", "surface", 3.0);
        assert_contrast(dark, "mint", "rail-current", 3.0);
    }

    #[test]
    fn dark_theme_contrast() {
        verify_theme(true);
    }

    #[test]
    fn light_theme_contrast() {
        verify_theme(false);
    }
}
