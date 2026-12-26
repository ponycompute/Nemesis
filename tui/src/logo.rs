//! The logo on the home screen, made by `assets/make_logo.py`.

use std::time::Duration;

use ratatui::style::Style;
use ratatui::text::{Line, Span};

use crate::ui::RED;

/// How long the logo takes to draw itself, left to right.
const REVEAL: Duration = Duration::from_millis(700);

pub struct Logo {
    pub width: u16,
    pub height: u16,
    source: &'static str,
}

/// Largest first. The last one is the name without the emblem.
const LOGOS: [Logo; 3] = [
    Logo {
        width: 156,
        height: 30,
        source: include_str!("../assets/logo-large.txt"),
    },
    Logo {
        width: 116,
        height: 23,
        source: include_str!("../assets/logo-medium.txt"),
    },
    Logo {
        width: 76,
        height: 17,
        source: include_str!("../assets/logo-name.txt"),
    },
];

/// The largest logo that fits, or `None` when the terminal is too small for any.
pub fn fitting(width: u16, height: u16) -> Option<&'static Logo> {
    LOGOS
        .iter()
        .find(|logo| logo.width <= width && logo.height <= height)
}

impl Logo {
    /// The logo as far as it has been drawn after `elapsed`.
    pub fn lines(&self, elapsed: Duration) -> Vec<Line<'static>> {
        let progress = (elapsed.as_secs_f32() / REVEAL.as_secs_f32()).min(1.0);
        let visible = (f32::from(self.width) * progress).round() as usize;
        let (art, colors) = self
            .source
            .split_once("---\n")
            .expect("logo has a color map");
        art.lines()
            .zip(colors.lines())
            .map(|(art, colors)| {
                let spans = art
                    .chars()
                    .zip(colors.chars())
                    .take(visible)
                    .map(|(dot, color)| {
                        let style = match color {
                            'r' => Style::new().fg(RED),
                            'm' => Style::new().bg(RED),
                            _ => Style::new(),
                        };
                        Span::styled(dot.to_string(), style)
                    });
                Line::from(spans.collect::<Vec<_>>())
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assets_match_their_declared_size_and_color_map() {
        for logo in &LOGOS {
            let (art, colors) = logo.source.split_once("---\n").unwrap();
            assert_eq!(art.lines().count(), usize::from(logo.height));
            assert_eq!(colors.lines().count(), usize::from(logo.height));
            for (art, colors) in art.lines().zip(colors.lines()) {
                assert_eq!(art.chars().count(), colors.chars().count());
                assert!(art.chars().count() <= usize::from(logo.width));
            }
        }
    }

    #[test]
    fn picks_the_largest_logo_that_fits() {
        assert_eq!(fitting(200, 50).unwrap().width, 156);
        assert_eq!(fitting(120, 40).unwrap().width, 116);
        assert_eq!(fitting(80, 19).unwrap().width, 76);
        assert!(fitting(60, 24).is_none());
        assert!(fitting(120, 5).is_none());
    }

    #[test]
    fn draws_itself_from_left_to_right() {
        let logo = fitting(120, 40).unwrap();
        let width = |t| logo.lines(t).iter().map(Line::width).max().unwrap();
        assert_eq!(width(Duration::ZERO), 0);
        assert!(width(REVEAL / 2) <= usize::from(logo.width).div_ceil(2));
        assert!(width(REVEAL) > 110);
    }
}
