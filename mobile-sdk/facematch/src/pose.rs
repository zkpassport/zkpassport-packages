use nalgebra::{Matrix3, Vector3};

#[derive(Clone, Copy, Debug)]
pub struct PoseFeatures {
    pub yaw: f32,      // [-1, 1]
    pub roll_deg: f32, // degrees
    pub pitch: f32,    // unitless
}

fn dist(a: (f32, f32), b: (f32, f32)) -> f32 {
    let dx = a.0 - b.0;
    let dy = a.1 - b.1;
    (dx * dx + dy * dy).sqrt()
}

// kps: [left_eye, right_eye, nose, mouth_left, mouth_right]
pub fn pose_from_5pts(kps: [[f32; 2]; 5]) -> PoseFeatures {
    let l = (kps[0][0], kps[0][1]);
    let r = (kps[1][0], kps[1][1]);
    let n = (kps[2][0], kps[2][1]);
    let ml = (kps[3][0], kps[3][1]);
    let mr = (kps[4][0], kps[4][1]);

    let io = dist(l, r).max(1e-6);
    let roll_deg = (r.1 - l.1).atan2(r.0 - l.0).to_degrees();

    let d_nr = dist(n, r);
    let d_nl = dist(n, l);
    let yaw = (d_nr - d_nl) / (d_nr + d_nl + 1e-6);

    let m_eye = ((l.0 + r.0) * 0.5, (l.1 + r.1) * 0.5);
    let m_mouth = ((ml.0 + mr.0) * 0.5, (ml.1 + mr.1) * 0.5);
    let pitch = ((m_eye.1 - n.1) / io) - ((n.1 - m_mouth.1) / io);

    PoseFeatures {
        yaw,
        roll_deg,
        pitch,
    }
}

/// Head angles in radians, with the same signs as `pose_from_5pts`: looking up and turning
/// toward the image's left are positive.
#[derive(Clone, Copy, Debug)]
pub struct HeadAngles {
    pub pitch: f32,
    pub yaw: f32,
}

// Stable face mesh points (nose, eye corners, mouth corners, chin, forehead, cheeks) and where
// they sit on MediaPipe's canonical face: x to the image's right, y up, z toward the camera.
const MESH_POINT_IDS: [usize; 15] = [1, 4, 6, 10, 33, 61, 133, 152, 168, 199, 234, 263, 291, 362, 454];
const CANONICAL_POINTS: [[f32; 3]; 15] = [
    [0.0, -1.126865, 7.475604],
    [0.0, -0.46317, 7.58658],
    [0.0, 2.473255, 5.788627],
    [0.0, 8.261778, 4.481535],
    [-4.445859, 2.663991, 3.173422],
    [-2.456206, -4.342621, 4.283884],
    [-1.856432, 2.585245, 3.757904],
    [0.0, -9.403378, 4.264492],
    [0.0, 3.271027, 5.236015],
    [0.0, -7.942194, 5.181173],
    [-7.664182, 0.673132, -2.435867],
    [4.445859, 2.663991, 3.173422],
    [2.456206, -4.342621, 4.283884],
    [1.856432, 2.585245, 3.757904],
    [7.664182, 0.673132, -2.435867],
];

/// Head angles from the face mesh model's points: x to the right, y down, z smaller when closer.
pub fn angles_from_mesh(mesh: &[[f32; 3]]) -> HeadAngles {
    let canonical: Vec<Vector3<f32>> =
        CANONICAL_POINTS.iter().map(|p| Vector3::new(p[0], p[1], p[2])).collect();
    let observed: Vec<Vector3<f32>> = MESH_POINT_IDS
        .iter()
        .map(|&id| Vector3::new(mesh[id][0], -mesh[id][1], -mesh[id][2]))
        .collect();
    let facing = best_rotation(&canonical, &observed) * Vector3::z();
    HeadAngles {
        pitch: facing.y.atan2(facing.x.hypot(facing.z)),
        yaw: -facing.x.atan2(facing.z),
    }
}

/// The rotation that best turns the `from` points into the `to` points (Kabsch method)
fn best_rotation(from: &[Vector3<f32>], to: &[Vector3<f32>]) -> Matrix3<f32> {
    let center = |points: &[Vector3<f32>]| points.iter().sum::<Vector3<f32>>() / points.len() as f32;
    let (from_center, to_center) = (center(from), center(to));
    let covariance: Matrix3<f32> = from
        .iter()
        .zip(to)
        .map(|(f, t)| (t - to_center) * (f - from_center).transpose())
        .sum();
    let svd = covariance.svd(true, true);
    let (u, v_t) = (svd.u.unwrap(), svd.v_t.unwrap());
    let mirror_fix = if (u * v_t).determinant() < 0.0 { -1.0 } else { 1.0 };
    u * Matrix3::from_diagonal(&Vector3::new(1.0, 1.0, mirror_fix)) * v_t
}

#[cfg(test)]
mod tests {
    use super::*;
    use nalgebra::Rotation3;

    #[test]
    fn reads_the_head_angles_of_a_turned_face() {
        // Turned 20° toward the image's right and tilted 10° up
        let head = Rotation3::from_axis_angle(&Vector3::y_axis(), 20f32.to_radians())
            * Rotation3::from_axis_angle(&Vector3::x_axis(), -10f32.to_radians());
        let mut mesh = vec![[0.0f32; 3]; 478];
        for (id, p) in MESH_POINT_IDS.iter().zip(CANONICAL_POINTS) {
            let turned = head * Vector3::new(p[0], p[1], p[2]) * 9.0;
            mesh[*id] = [128.0 + turned.x, 128.0 - turned.y, -turned.z];
        }

        let angles = angles_from_mesh(&mesh);

        assert!((angles.pitch - 10f32.to_radians()).abs() < 1e-3);
        assert!((angles.yaw + 20f32.to_radians()).abs() < 1e-3);
    }
}
