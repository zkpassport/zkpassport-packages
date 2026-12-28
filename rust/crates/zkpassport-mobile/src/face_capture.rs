//! The rules of the face match's camera screen that are the same on every phone: where the face
//! has to be, when it matches the ID's photo, how often a user can try, and the head circle of a
//! strict face match. The camera, the face detector and the drawing stay in each platform's code.

use rand::Rng;
use std::collections::VecDeque;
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

/// The least similarity of two faceprints of the same person, as in the ZKPassport app.
#[uniffi::export]
pub fn face_match_threshold() -> f32 {
    0.45
}

const COMPARISONS_KEPT: usize = 5;
const MATCHES_NEEDED: usize = 3;

/// The last comparisons of the live face with the ID's photo. One comparison can be wrong, so
/// several have to match.
#[derive(uniffi::Object)]
pub struct PhotoComparisons {
    last_results: Mutex<VecDeque<bool>>,
}

#[uniffi::export]
impl PhotoComparisons {
    #[allow(clippy::new_without_default)]
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self { last_results: Mutex::default() }
    }

    /// Adds the comparison of a new faceprint, and tells whether it matches.
    pub fn add(&self, similarity: f32) -> bool {
        let is_match = similarity >= face_match_threshold();
        let mut last_results = self.last_results.lock().unwrap();
        if last_results.len() == COMPARISONS_KEPT {
            last_results.pop_front();
        }
        last_results.push_back(is_match);
        is_match
    }

    pub fn enough_match(&self) -> bool {
        self.last_results.lock().unwrap().iter().filter(|&&is_match| is_match).count() >= MATCHES_NEEDED
    }

    /// Forgets the comparisons, for when the face left its place or the match starts again.
    pub fn clear(&self) {
        self.last_results.lock().unwrap().clear();
    }
}

const FACE_SCANS_ALLOWED: usize = 5;
const FACE_SCANS_PERIOD_SECONDS: u64 = 10 * 60;

/// Adds a face scan that starts now to the times of the earlier ones, in seconds since 1970. Gives
/// the times to save, or nothing when there were too many scans lately. The phone deletes the saved
/// times once a face matches.
#[uniffi::export]
pub fn add_face_scan(earlier_scans: Vec<u64>, now: u64) -> Option<Vec<u64>> {
    let mut recent_scans = earlier_scans;
    recent_scans.retain(|&scan| scan + FACE_SCANS_PERIOD_SECONDS > now);
    if recent_scans.len() >= FACE_SCANS_ALLOWED {
        return None;
    }
    recent_scans.push(now);
    Some(recent_scans)
}

/// Where the head points, in radians. `right` and `down` grow as the head turns to the right and
/// to the bottom of the screen.
#[derive(Clone, Copy, uniffi::Record)]
pub struct HeadPose {
    pub right: f64,
    pub down: f64,
}

const PART_COUNT: usize = 8;
/// The last part may stay unlit: some people cannot tilt their head far enough up or down.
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
/// part of the ring lights up when the head points at it. Every circle starts at a random part and
/// goes in a random direction, and the parts light up in that order.
#[derive(uniffi::Object)]
pub struct HeadCircle {
    start: HeadPose,
    first_part: usize,
    is_clockwise: bool,
    lit_count: Mutex<usize>,
}

#[uniffi::export]
impl HeadCircle {
    /// `start` is the pose of the head while it looks at the camera.
    #[uniffi::constructor]
    pub fn new(start: HeadPose) -> Self {
        let mut random = rand::rngs::OsRng;
        Self::with_order(start, random.gen_range(0..PART_COUNT), random.gen())
    }

    /// The part to light, if the head points at the next one or the one after it. A head that points
    /// to the other side of the ring starts the circle again.
    pub fn follow(&self, pose: HeadPose) -> Option<u32> {
        let part = self.part_pointed_at(pose)?;
        let mut lit_count = self.lit_count.lock().unwrap();
        match self.steps_ahead(part, *lit_count) {
            0 | 1 => Some(part as u32),
            4 | 5 => {
                *lit_count = 0;
                None
            }
            _ => None,
        }
    }

    /// Lights the parts up to this one. The phone calls this once the frame that pointed at the part
    /// shows the same person as the matched face.
    pub fn light(&self, part: u32) -> HeadCircleProgress {
        let mut lit_count = self.lit_count.lock().unwrap();
        // The circle can have started again while the phone compared the faces
        let steps_ahead = self.steps_ahead(part as usize, *lit_count);
        if steps_ahead <= 1 {
            *lit_count += steps_ahead + 1;
        }
        self.progress_with(*lit_count)
    }

    pub fn progress(&self) -> HeadCircleProgress {
        self.progress_with(*self.lit_count.lock().unwrap())
    }
}

impl HeadCircle {
    fn with_order(start: HeadPose, first_part: usize, is_clockwise: bool) -> Self {
        Self { start, first_part, is_clockwise, lit_count: Mutex::default() }
    }

    fn part_pointed_at(&self, pose: HeadPose) -> Option<usize> {
        let right = pose.right - self.start.right;
        let down = pose.down - self.start.down;
        if right.hypot(down) <= MIN_MOVEMENT {
            return None;
        }
        let clockwise_from_top = (-right).atan2(down) + PI;
        Some(((clockwise_from_top / TAU * PART_COUNT as f64) as usize).min(PART_COUNT - 1))
    }

    /// The part that lights up after `position` others.
    fn part_at(&self, position: usize) -> usize {
        let steps = position % PART_COUNT;
        (self.first_part + if self.is_clockwise { steps } else { PART_COUNT - steps }) % PART_COUNT
    }

    /// How many parts light up before this one.
    fn position_of(&self, part: usize) -> usize {
        let clockwise_steps = (part + PART_COUNT - self.first_part) % PART_COUNT;
        if self.is_clockwise { clockwise_steps } else { (PART_COUNT - clockwise_steps) % PART_COUNT }
    }

    /// How many steps this part is ahead of the next one to light. A part just behind it is 7 ahead.
    fn steps_ahead(&self, part: usize, lit_count: usize) -> usize {
        (self.position_of(part) + PART_COUNT - lit_count % PART_COUNT) % PART_COUNT
    }

    fn progress_with(&self, lit_count: usize) -> HeadCircleProgress {
        let next_part = self.part_at(lit_count);
        HeadCircleProgress {
            lit_parts: (0..PART_COUNT).map(|part| self.position_of(part) < lit_count).collect(),
            next_part: next_part as u32,
            next_direction: DIRECTIONS[next_part].to_string(),
            is_complete: lit_count >= PARTS_TO_LIGHT,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const START: HeadPose = HeadPose { right: 0.1, down: -0.05 };

    /// A pose that points at the middle of a part of the ring.
    fn towards(part: usize) -> HeadPose {
        let (right, down) = [
            (0.1, -0.3), (0.3, -0.1), (0.3, 0.1), (0.1, 0.3), (-0.1, 0.3), (-0.3, 0.1), (-0.3, -0.1), (-0.1, -0.3),
        ][part];
        HeadPose { right: START.right + right, down: START.down + down }
    }

    #[test]
    fn three_of_the_last_five_comparisons_have_to_match() {
        let comparisons = PhotoComparisons::new();
        assert!(comparisons.add(0.45));
        assert!(comparisons.add(0.9));
        assert!(!comparisons.add(0.44));
        assert!(!comparisons.enough_match());
        comparisons.add(0.5);
        assert!(comparisons.enough_match());

        // The first match is now six comparisons old
        comparisons.add(0.1);
        assert!(comparisons.enough_match());
        comparisons.add(0.1);
        assert!(!comparisons.enough_match());

        for _ in 0..3 {
            comparisons.add(0.9);
        }
        comparisons.clear();
        assert!(!comparisons.enough_match());
    }

    #[test]
    fn sixth_face_scan_has_to_wait() {
        let mut scans = Vec::new();
        for second in 0..5 {
            scans = add_face_scan(scans, 1000 + second).unwrap();
        }
        assert_eq!(scans, [1000, 1001, 1002, 1003, 1004]);
        assert_eq!(add_face_scan(scans.clone(), 1599), None);
        assert_eq!(add_face_scan(scans, 1600), Some(vec![1001, 1002, 1003, 1004, 1600]));
    }

    #[test]
    fn head_points_at_the_part_it_moved_towards() {
        for part in 0..PART_COUNT {
            assert_eq!(HeadCircle::with_order(START, part, true).follow(towards(part)), Some(part as u32));
        }
    }

    #[test]
    fn head_that_barely_moved_points_at_no_part() {
        let barely_moved = HeadPose { right: START.right + 0.1, down: START.down + 0.1 };
        assert_eq!(HeadCircle::with_order(START, 3, true).follow(barely_moved), None);
    }

    #[test]
    fn parts_light_up_in_the_order_of_the_circle() {
        for (is_clockwise, order) in [(true, [6, 7, 0, 1, 2, 3, 4]), (false, [6, 5, 4, 3, 2, 1, 0])] {
            let circle = HeadCircle::with_order(START, 6, is_clockwise);
            for (lit_before, part) in order.into_iter().enumerate() {
                let before = circle.progress();
                assert_eq!(before.next_part, part as u32);
                assert_eq!(before.next_direction, DIRECTIONS[part]);
                assert_eq!(before.lit_parts.iter().filter(|&&is_lit| is_lit).count(), lit_before);
                assert!(!before.is_complete);

                assert_eq!(circle.follow(towards(part)), Some(part as u32));
                assert!(circle.light(part as u32).lit_parts[part]);
            }
            assert!(circle.progress().is_complete);
        }
    }

    #[test]
    fn quick_head_movement_can_skip_one_part_but_not_two() {
        let circle = HeadCircle::with_order(START, 0, true);
        assert_eq!(circle.follow(towards(2)), None);
        assert_eq!(circle.follow(towards(1)), Some(1));
        assert_eq!(circle.light(1).lit_parts, [true, true, false, false, false, false, false, false]);
        assert_eq!(circle.progress().next_part, 2);
    }

    #[test]
    fn head_on_the_other_side_starts_the_circle_again() {
        let circle = HeadCircle::with_order(START, 0, true);
        circle.light(0);
        circle.light(1);
        // Back at a lit part: nothing is lost
        assert_eq!(circle.follow(towards(0)), None);
        assert_eq!(circle.progress().next_part, 2);

        assert_eq!(circle.follow(towards(6)), None);
        assert_eq!(circle.progress().next_part, 0);
        // The answer for a frame from before the new start
        assert_eq!(circle.light(2).next_part, 0);
    }
}
