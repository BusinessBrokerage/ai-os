//! Spring2D critically damped 60 Hz locomotion physics with >45 WPM shyness retreat (pure std).

/// Typing cadence threshold above which the HUD retreats quietly to the bezel periphery.
pub const SHYNESS_WPM_THRESHOLD: f32 = 45.0;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Spring2D {
    pub x: f32,
    pub y: f32,
    pub vx: f32,
    pub vy: f32,
    pub omega: f32,
}

impl Spring2D {
    pub fn new(x: f32, y: f32, omega: f32) -> Self {
        Self {
            x,
            y,
            vx: 0.0,
            vy: 0.0,
            omega: omega.max(0.1),
        }
    }

    /// Semi-implicit Euler critically damped spring update (`a = -omega^2 * (p - t) - 2*omega*v`).
    pub fn step(&mut self, target_x: f32, target_y: f32, dt: f32) {
        let safe_dt = dt.clamp(0.0, 0.05);
        let w = self.omega;
        let ax = -w * w * (self.x - target_x) - 2.0 * w * self.vx;
        let ay = -w * w * (self.y - target_y) - 2.0 * w * self.vy;
        self.vx += ax * safe_dt;
        self.vy += ay * safe_dt;
        self.x += self.vx * safe_dt;
        self.y += self.vy * safe_dt;
    }
}

/// Retreats target to the nearest horizontal screen bezel when typing exceeds `SHYNESS_WPM_THRESHOLD`.
pub fn choose_target_with_shyness(base_x: f32, base_y: f32, screen_w: f32, wpm: f32) -> (f32, f32) {
    if wpm > SHYNESS_WPM_THRESHOLD {
        let margin = 24.0;
        let x = if base_x >= screen_w * 0.5 {
            (screen_w - margin).max(0.0)
        } else {
            margin
        };
        (x, base_y)
    } else {
        (base_x, base_y)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spring_converges_smoothly_to_target() {
        let mut s = Spring2D::new(0.0, 0.0, 14.0);
        for _ in 0..120 {
            s.step(100.0, 50.0, 1.0 / 60.0);
        }
        assert!((s.x - 100.0).abs() < 0.2, "x={}", s.x);
        assert!((s.y - 50.0).abs() < 0.2, "y={}", s.y);
    }

    #[test]
    fn shyness_retreats_only_above_45_wpm() {
        assert_eq!(choose_target_with_shyness(400.0, 200.0, 1920.0, 45.0), (400.0, 200.0));
        assert_eq!(choose_target_with_shyness(400.0, 200.0, 1920.0, 62.0), (24.0, 200.0));
        assert_eq!(choose_target_with_shyness(1500.0, 200.0, 1920.0, 62.0), (1896.0, 200.0));
    }
}
