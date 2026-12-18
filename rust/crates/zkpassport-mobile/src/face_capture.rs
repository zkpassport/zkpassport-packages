//! The rules of the face match's camera screen that are the same on every phone: where the face
//! has to be, and the head circle of a strict face match. The camera, the face detector and the
//! drawing stay in each platform's code.

use std::f64::consts::{PI, TAU};
use std::sync::Mutex;

/// A face in an upright camera frame, in fractions of the frame's width and height. Every phone
/// gives frames of the same shape: 9 wide and 16 high.
#[derive(Clone, Copy, uniffi::Record)]
pub struct FaceInFrame {
    pub middle_x: f64,
    pub middle_y: f64,
    pub width: f64,
}

/// A face further away than this counts as no face.
#[uniffi::export]
pub fn face_is_close_enough(face: FaceInFrame) -> bool {
    face.width > 0.25
}

/// Whether the face is in the middle of the frame, where the screen shows the oval.
#[uniffi::export]
pub fn face_is_centered(face: FaceInFrame) -> bool {
    (face.middle_x - 0.5).abs() < 0.16 && (face.middle_y - 0.5).abs() < 0.18
}

/// Where the head points, in radians. `right` and `down` grow as the head turns to the right and
/// to the bottom of the screen.
#[derive(Clone, Copy, uniffi::Record)]
pub struct HeadPose {
    pub right: f64,
    pub down: f64,
}

const PART_COUNT: usize = 8;
/// One part may stay unlit: some people cannot tilt their head far enough up or down.
const PARTS_TO_LIGHT: usize = 7;
/// Where the user moves their head to light each part.
const DIRECTIONS: [&str; PART_COUNT] =
    ["up", "to the right", "to the right", "down", "down", "to the left", "to the left", "up"];
/// How far the head has to move from where it started to point at a part: about 9 degrees.
const MIN_MOVEMENT: f64 = 0.16;

/// The number of parts of the ring around the oval. Part 0 starts at the top of the ring, and the
/// parts go clockwise.
#[uniffi::export]
pub fn head_circle_part_count() -> u32 {
    PART_COUNT as u32
}

#[derive(uniffi::Record)]
pub struct HeadCircleProgress {
    /// For each part of the ring, whether it is lit.
    pub lit_parts: Vec<bool>,
    /// The part the screen asks for next, and where the user moves their head to light it.
    pub next_part: u32,
    pub next_direction: String,
    pub is_complete: bool,
}

/// The head circle of a strict face match. The user moves their head in a slow circle, and each
/// part of the ring lights up when the head points at it.
#[derive(uniffi::Object)]
pub struct HeadCircle {
    start: HeadPose,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    lit_parts: [bool; PART_COUNT],
    next_part: usize,
}

#[uniffi::export]
impl HeadCircle {
    /// `start` is the pose of the head while it looks at the camera.
    #[uniffi::constructor]
    pub fn new(start: HeadPose) -> Self {
        Self { start, state: Mutex::default() }
    }

    /// The unlit part the head points at, if it points at one.
    pub fn unlit_part_pointed_at(&self, pose: HeadPose) -> Option<u32> {
        let right = pose.right - self.start.right;
        let down = pose.down - self.start.down;
        if right.hypot(down) <= MIN_MOVEMENT {
            return None;
        }
        let clockwise_from_top = (-right).atan2(down) + PI;
        let part = ((clockwise_from_top / TAU * PART_COUNT as f64) as usize).min(PART_COUNT - 1);
        (!self.state.lock().unwrap().lit_parts[part]).then_some(part as u32)
    }

    /// Lights a part. The phone calls this once the frame that pointed at the part shows the same
    /// person as the matched face. The arrow stays on the part it asks for until that part is lit:
    /// a quick head movement can light another part, and an arrow that followed it would jump.
    pub fn light(&self, part: u32) -> HeadCircleProgress {
        let mut state = self.state.lock().unwrap();
        let part = part as usize;
        state.lit_parts[part] = true;
        let asked = state.next_part;
        state.next_part = (0..PART_COUNT)
            .map(|step| (asked + step) % PART_COUNT)
            .find(|&candidate| !state.lit_parts[candidate])
            .unwrap_or(part);
        progress(&state)
    }

    pub fn progress(&self) -> HeadCircleProgress {
        progress(&self.state.lock().unwrap())
    }
}

fn progress(state: &State) -> HeadCircleProgress {
    HeadCircleProgress {
        lit_parts: state.lit_parts.to_vec(),
        next_part: state.next_part as u32,
        next_direction: DIRECTIONS[state.next_part].to_string(),
        is_complete: state.lit_parts.iter().filter(|&&is_lit| is_lit).count() >= PARTS_TO_LIGHT,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn circle() -> HeadCircle {
        HeadCircle::new(HeadPose { right: 0.1, down: -0.05 })
    }

    /// A pose that is `right` and `down` away from the start pose of `circle()`.
    fn moved(right: f64, down: f64) -> HeadPose {
        HeadPose { right: 0.1 + right, down: -0.05 + down }
    }

    #[test]
    fn head_points_at_the_part_it_moved_towards() {
        let towards_each_part =
            [(0.1, -0.3), (0.3, -0.1), (0.3, 0.1), (0.1, 0.3), (-0.1, 0.3), (-0.3, 0.1), (-0.3, -0.1), (-0.1, -0.3)];
        for (part, (right, down)) in towards_each_part.into_iter().enumerate() {
            assert_eq!(circle().unlit_part_pointed_at(moved(right, down)), Some(part as u32));
        }
    }

    #[test]
    fn head_that_barely_moved_points_at_no_part() {
        assert_eq!(circle().unlit_part_pointed_at(moved(0.1, 0.1)), None);
    }

    #[test]
    fn circle_is_complete_with_one_part_unlit() {
        let circle = circle();
        assert_eq!(circle.progress().next_part, 0);
        assert_eq!(circle.progress().next_direction, "up");

        // Another part than the one asked for leaves the arrow where it is
        let after_part_2 = circle.light(2);
        assert_eq!(after_part_2.next_part, 0);
        assert_eq!(after_part_2.next_direction, "up");
        assert_eq!(circle.unlit_part_pointed_at(moved(0.3, 0.1)), None);
        assert_eq!(circle.light(3).next_part, 0);

        // Once the asked part is lit, the arrow moves on to the first unlit part after it
        assert_eq!(circle.light(0).next_part, 1);
        assert_eq!(circle.light(1).next_part, 4);

        for part in [4, 5] {
            assert!(!circle.light(part).is_complete);
        }
        let complete = circle.light(6);
        assert!(complete.is_complete);
        assert_eq!(complete.lit_parts, [true, true, true, true, true, true, true, false]);
    }
}
