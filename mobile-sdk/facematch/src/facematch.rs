use anyhow::{Context, Result};
use image::{DynamicImage, GenericImageView, ImageBuffer, Rgb};
use nalgebra as na;
use ndarray::{Array, Array4, Axis, Ix2, Ix3};
use ort::{session::Session, value::Tensor};
use serde::{Deserialize, Serialize};

use crate::pose::{self, HeadAngles};

#[cfg(target_os = "ios")]
use ort::execution_providers::coreml::{CoreMLComputeUnits, CoreMLExecutionProvider};

// Global sessions for reuse across calls
static mut DETECTION_SESSION: Option<Session> = None;
static mut RECOGNITION_SESSION: Option<Session> = None;
static mut HEAD_POSE_SESSION: Option<Session> = None;

// The values the OpenCV model zoo uses for YuNet
const FACE_DETECTION_THRESHOLD: f32 = 0.6;
const FACE_NMS_THRESHOLD: f32 = 0.3;

const IN_W: usize = 640;
const IN_H: usize = 640;
// YuNet finds faces of about 10 to 300 pixels. The photo is scaled to fill only this part of
// the model input, so that a face filling the whole photo stays in that range.
const MAX_PHOTO_SIDE: u32 = 320;
const ALIGNED_W: usize = 112;
const ALIGNED_H: usize = 112;
// The face mesh model wants the face upright in the middle of its input, with margin around it
const HEAD_POSE_INPUT: usize = 256;
const HEAD_POSE_CROP_SCALE: f32 = 1.5;

// Where the 5 landmarks sit in the aligned crop. SFace was trained on crops aligned this way.
const REF_5PTS: [[f32; 2]; 5] = [
    [38.2946, 51.6963],
    [73.5318, 51.5014],
    [56.0252, 71.7366],
    [41.5493, 92.3655],
    [70.7299, 92.2041],
];

#[derive(Clone, Debug)]
struct Cand {
    score: f32,
    x1: f32,
    y1: f32,
    x2: f32,
    y2: f32,
    kps: [[f32; 2]; 5],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Timing {
    pub name: String,
    pub duration_ms: f32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DetectionResult {
    pub landmarks: [[f32; 2]; 5],
    pub bbox: [f32; 4],
    pub score: f32,
    #[serde(skip)]
    pub head_angles: Option<HeadAngles>,
}

#[cfg(target_os = "ios")]
fn detection_session(model: &str) -> Result<Session> {
    let ep = CoreMLExecutionProvider::default()
        .with_compute_units(CoreMLComputeUnits::CPUAndNeuralEngine) // try ALL vs CPUAndNE vs CPUOnly
        .with_profile_compute_plan(true) // log per-op HW
        .with_static_input_shapes(true) // require fixed shapes
        .with_subgraphs(false) // usually avoid unless your model needs it
        .build();

    let session = Session::builder()?
        .with_execution_providers([ep])?
        // .with_optimization_level(GraphOptimizationLevel::Level3)? // enable fusions
        .commit_from_file(model)?;
    Ok(session)
}

#[cfg(not(target_os = "ios"))]
fn detection_session(model: &str) -> Result<Session> {
    cpu_session(model)
}

fn cpu_session(model: &str) -> Result<Session> {
    let session = Session::builder()?
        .commit_from_file(model)
        .with_context(|| format!("loading model at {}", model))?;
    Ok(session)
}

/// Initialize both detection and recognition sessions.
/// Must be called once before using detection or embedding.
/// Called on mount of the facematch component
pub fn init_sessions(detector_path: &str, recognition_path: &str) -> Result<()> {
  unsafe {
    let det_ptr = std::ptr::addr_of_mut!(DETECTION_SESSION);
    let rec_ptr = std::ptr::addr_of_mut!(RECOGNITION_SESSION);

    if (*det_ptr).is_some() {
      return Err(anyhow::anyhow!("sessions already initialized - call cleanup_sessions first"));
    }
    let det = detection_session(detector_path)
      .with_context(|| format!("loading detector at {}", detector_path))?;
    // Core ML cannot run the 8-bit layers of the recognition model. It would cut the model into
    // about 30 pieces and run slower than the CPU alone.
    let rec = cpu_session(recognition_path)
      .with_context(|| format!("loading recognition model at {}", recognition_path))?;

    *det_ptr = Some(det);
    *rec_ptr = Some(rec);

    Ok(())
  }
}

/// Loads the face mesh model that gives the head angles. Only Android uses it: iOS reads the
/// angles from Apple Vision.
#[cfg(target_os = "android")]
pub fn init_head_pose_session(model_path: &str) -> Result<()> {
  let session = cpu_session(model_path)?;
  unsafe {
    *std::ptr::addr_of_mut!(HEAD_POSE_SESSION) = Some(session);
  }
  Ok(())
}

/// Cleanup both sessions and free memory.
/// Called on unmount of the facematch component
pub fn cleanup_sessions() {
  unsafe {
    let det_ptr = std::ptr::addr_of_mut!(DETECTION_SESSION);
    let rec_ptr = std::ptr::addr_of_mut!(RECOGNITION_SESSION);

    *det_ptr = None;
    *rec_ptr = None;
    *std::ptr::addr_of_mut!(HEAD_POSE_SESSION) = None;
  }
}

/// Runs the recognition model on a preprocessed 112x112 RGB tensor and returns the raw embedding row.
/// TODO: Remove timings
pub fn embed_face(sess: &mut Session, x: &Array4<f32>) -> Result<(Vec<f32>, Vec<Timing>)> {
    let mut timings = Vec::new();
    let start = std::time::Instant::now();

    let t = Tensor::from_array(x.clone().into_dyn())?;
    let outs = sess.run(ort::inputs![t])?;
    let view: ndarray::ArrayViewD<'_, f32> = outs[0].try_extract_array()?;
    let row = view
        .into_dimensionality::<Ix2>()?
        .index_axis(Axis(0), 0)
        .to_owned();

    let end = std::time::Instant::now();
    let duration = end.duration_since(start);
    timings.push(Timing { name: "embed_face".to_string(), duration_ms: duration.as_secs_f32() * 1000.0 });

    Ok((row.into_raw_vec_and_offset().0, timings))
}

/// Face detection only
pub fn analyze_detection(
    img: DynamicImage,
) -> Result<(DetectionResult, Vec<Timing>)> {
    let mut timings = Vec::new();

    // Get global detection session
    let start_session = std::time::Instant::now();
    let det_sess = unsafe {
        let det_ptr = std::ptr::addr_of_mut!(DETECTION_SESSION);
        (*det_ptr).as_mut()
            .context("detection session not initialized - call init_sessions first")?
    };
    let duration_ms = start_session.elapsed().as_secs_f32() * 1000.0;
    timings.push(Timing { name: "fetch detection session".to_string(), duration_ms });

    let start_letterbox = std::time::Instant::now();

    let (tensor, scale, pad_x, pad_y) =
        letterbox_to_bgr_tensor(&img, IN_W as u32, IN_H as u32, MAX_PHOTO_SIDE)?;
    let duration_ms = start_letterbox.elapsed().as_secs_f32() * 1000.0;
    timings.push(Timing { name: "letterbox_to_bgr_tensor".to_string(), duration_ms });

    let start_inference = std::time::Instant::now();
    // Detector inference
    let t = Tensor::from_array(tensor.into_dyn())?;
    let outs = det_sess.run(ort::inputs![t])?;
    let duration_ms = start_inference.elapsed().as_secs_f32() * 1000.0;
    timings.push(Timing { name: "detector inference".to_string(), duration_ms });

    let start_decode = std::time::Instant::now();
    // YuNet scores every cell of three grids, one grid per stride. Box centers and landmarks
    // are offsets from the cell, in units of the stride.
    let mut cands = Vec::new();
    for stride in [8usize, 16, 32] {
        let cls = outs[format!("cls_{stride}").as_str()].try_extract_array::<f32>()?;
        let obj = outs[format!("obj_{stride}").as_str()].try_extract_array::<f32>()?;
        let bbox = outs[format!("bbox_{stride}").as_str()].try_extract_array::<f32>()?;
        let kps = outs[format!("kps_{stride}").as_str()].try_extract_array::<f32>()?;

        let cls = cls.into_dimensionality::<Ix3>()?;
        let obj = obj.into_dimensionality::<Ix3>()?;
        let bbox = bbox.into_dimensionality::<Ix3>()?;
        let kps = kps.into_dimensionality::<Ix3>()?;

        let cols = IN_W / stride;
        let rows = IN_H / stride;
        anyhow::ensure!(
            cls.shape()[1] == cols * rows,
            "detector output has {} cells, expected {} for stride {}",
            cls.shape()[1],
            cols * rows,
            stride
        );
        let stride = stride as f32;

        for p in 0..cols * rows {
            let s = (cls[[0, p, 0]].clamp(0.0, 1.0) * obj[[0, p, 0]].clamp(0.0, 1.0)).sqrt();
            if s < FACE_DETECTION_THRESHOLD {
                continue;
            }

            let col = (p % cols) as f32;
            let row = (p / cols) as f32;

            let cx = (col + bbox[[0, p, 0]]) * stride;
            let cy = (row + bbox[[0, p, 1]]) * stride;
            let w = bbox[[0, p, 2]].exp() * stride;
            let h = bbox[[0, p, 3]].exp() * stride;

            let x1 = cx - w / 2.0;
            let y1 = cy - h / 2.0;
            let x2 = cx + w / 2.0;
            let y2 = cy + h / 2.0;

            let mut pts = [[0f32; 2]; 5];
            for k in 0..5 {
                pts[k] = [
                    (col + kps[[0, p, 2 * k]]) * stride,
                    (row + kps[[0, p, 2 * k + 1]]) * stride,
                ];
            }

            let (x1i, y1i, x2i, y2i, ptsi) =
                undo_letterbox(x1, y1, x2, y2, &pts, scale, pad_x, pad_y);
            cands.push(Cand {
                score: s,
                x1: x1i,
                y1: y1i,
                x2: x2i,
                y2: y2i,
                kps: ptsi,
            });
        }
    }
    let duration_ms = start_decode.elapsed().as_secs_f32() * 1000.0;
    timings.push(Timing { name: "detector decode".to_string(), duration_ms });

    // NMS, pick biggest
    let keep = nms(&mut cands, FACE_NMS_THRESHOLD);
    let face = keep
        .into_iter()
        .max_by(|a, b| {
            ((a.x2 - a.x1) * (a.y2 - a.y1))
                .partial_cmp(&((b.x2 - b.x1) * (b.y2 - b.y1)))
                .unwrap()
        })
        .context("no_face_found")?;

    // A head pose failure must not hide the face: regular mode needs no angles, and strict mode
    // falls back to the estimate from the 5 landmarks
    let head_angles = head_angles(&img, &face, &mut timings).unwrap_or(None);

    Ok((
        DetectionResult {
            landmarks: face.kps,
            bbox: [face.x1, face.y1, face.x2, face.y2],
            score: face.score,
            head_angles,
        },
        timings,
    ))
}

/// Head angles from the face mesh model, when it is loaded
fn head_angles(img: &DynamicImage, face: &Cand, timings: &mut Vec<Timing>) -> Result<Option<HeadAngles>> {
    let session = unsafe { (*std::ptr::addr_of_mut!(HEAD_POSE_SESSION)).as_mut() };
    let Some(session) = session else { return Ok(None) };

    let start = std::time::Instant::now();
    let input = Tensor::from_array(head_pose_input(img, face).into_dyn())?;
    let outs = session.run(ort::inputs![input])?;
    let face_presence = outs["face_presence"].try_extract_array::<f32>()?;
    if !face_presence.first().is_some_and(|&logit| logit >= 0.0) {
        return Ok(None);
    }
    let mesh: Vec<[f32; 3]> = outs["landmarks"]
        .try_extract_array::<f32>()?
        .iter()
        .copied()
        .collect::<Vec<f32>>()
        .chunks_exact(3)
        .map(|p| [p[0], p[1], p[2]])
        .collect();
    timings.push(Timing { name: "head pose".to_string(), duration_ms: start.elapsed().as_secs_f32() * 1000.0 });

    Ok(Some(pose::angles_from_mesh(&mesh)))
}

/// The face cut out of the photo, turned upright by the eye line and scaled to the model input
fn head_pose_input(img: &DynamicImage, face: &Cand) -> Array4<f32> {
    let [left_eye, right_eye] = [face.kps[0], face.kps[1]];
    let (sin, cos) = (right_eye[1] - left_eye[1]).atan2(right_eye[0] - left_eye[0]).sin_cos();
    let center_x = (face.x1 + face.x2) / 2.0;
    let center_y = (face.y1 + face.y2) / 2.0;
    let crop_side = (face.x2 - face.x1).max(face.y2 - face.y1) * HEAD_POSE_CROP_SCALE;
    let step = crop_side / HEAD_POSE_INPUT as f32;
    let half = HEAD_POSE_INPUT as f32 / 2.0;

    let rgb = img.to_rgb8();
    let (width, height) = (rgb.width() as usize, rgb.height() as usize);
    let raw = rgb.into_raw();

    let mut input = Array4::zeros((1, HEAD_POSE_INPUT, HEAD_POSE_INPUT, 3));
    for v in 0..HEAD_POSE_INPUT {
        for u in 0..HEAD_POSE_INPUT {
            let dx = (u as f32 - half) * step;
            let dy = (v as f32 - half) * step;
            let x = center_x + dx * cos - dy * sin;
            let y = center_y + dx * sin + dy * cos;
            for ch in 0..3 {
                input[[0, v, u, ch]] = sample_rgb(&raw, width, height, x, y, ch) / 255.0;
            }
        }
    }
    input
}

/// Face embedding only
pub fn analyze_embedding(
    img: DynamicImage,
    landmarks: [[f32; 2]; 5],
) -> Result<(Vec<f32>, Vec<Timing>)> {
    let mut timings = Vec::new();

    let start_session = std::time::Instant::now();
    // Get global recognition session
    let rec_sess = unsafe {
        let rec_ptr = std::ptr::addr_of_mut!(RECOGNITION_SESSION);
        (*rec_ptr).as_mut()
            .context("recognition session not initialized - call init_sessions first")?
    };
    let duration_ms = start_session.elapsed().as_secs_f32() * 1000.0;
    timings.push(Timing { name: "fetch recognition session".to_string(), duration_ms });

    // Align to 112x112 using provided landmarks
    let aligned = align_to_112(&img, &landmarks)?;

    // Preprocess → recognition model → embedding
    let x = preprocess_recognition(&aligned);
    let (embedding, mut inference_timings) = embed_face(rec_sess, &x)?;

    // Add inference timings
    timings.append(&mut inference_timings);

    Ok((embedding, timings))
}

fn letterbox_to_bgr_tensor(
    img: &DynamicImage,
    out_w: u32,
    out_h: u32,
    max_side: u32,
) -> Result<(Array4<f32>, f32, u32, u32)> {
    // The image goes in the top-left corner and the rest stays black, as OpenCV pads for YuNet
    let (w, h) = img.dimensions();
    let im_ratio = h as f32 / w as f32;
    let (new_w, new_h) = if im_ratio > 1.0 {
        let nh = max_side; // height fits
        let nw = ((nh as f32) / im_ratio).floor() as u32;
        (nw, nh)
    } else {
        let nw = max_side; // width fits
        let nh = ((nw as f32) * im_ratio).floor() as u32;
        (nw, nh)
    };
    let det_scale = new_h as f32 / h as f32;

    // Use nearest neighbor for faster preprocessing
    let resized = img
        .resize_exact(new_w, new_h, image::imageops::Nearest)
        .to_rgb8();

    let mut canvas = ImageBuffer::<Rgb<u8>, Vec<u8>>::from_pixel(out_w, out_h, Rgb([0, 0, 0]));
    image::imageops::replace(&mut canvas, &resized, 0, 0);

    // YuNet takes BGR pixels in the 0..255 range, in NCHW layout
    let mut x = Array::zeros((1, 3, out_h as usize, out_w as usize));
    let channel_size = (out_w * out_h) as usize;
    let (b_slice, rest) = x.as_slice_mut().unwrap().split_at_mut(channel_size);
    let (g_slice, r_slice) = rest.split_at_mut(channel_size);
    for (i, rgb) in canvas.as_raw().chunks_exact(3).enumerate() {
        r_slice[i] = rgb[0] as f32;
        g_slice[i] = rgb[1] as f32;
        b_slice[i] = rgb[2] as f32;
    }

    // pad_x, pad_y are zero due to top-left placement
    Ok((x, det_scale, 0, 0))
}

fn undo_letterbox(
    x1: f32,
    y1: f32,
    x2: f32,
    y2: f32,
    kps: &[[f32; 2]; 5],
    scale: f32,
    pad_x: u32,
    pad_y: u32,
) -> (f32, f32, f32, f32, [[f32; 2]; 5]) {
    let inv = |x: f32, y: f32| -> (f32, f32) {
        let xi = (x - pad_x as f32) / scale;
        let yi = (y - pad_y as f32) / scale;
        (xi, yi)
    };
    let (x1i, y1i) = inv(x1, y1);
    let (x2i, y2i) = inv(x2, y2);
    let mut out = [[0f32; 2]; 5];
    for i in 0..5 {
        let (xi, yi) = inv(kps[i][0], kps[i][1]);
        out[i] = [xi, yi];
    }
    (x1i, y1i, x2i, y2i, out)
}

fn iou(a: &Cand, b: &Cand) -> f32 {
    let x1 = a.x1.max(b.x1);
    let y1 = a.y1.max(b.y1);
    let x2 = a.x2.min(b.x2);
    let y2 = a.y2.min(b.y2);
    let w = (x2 - x1).max(0.0);
    let h = (y2 - y1).max(0.0);
    let inter = w * h;
    let area_a = (a.x2 - a.x1) * (a.y2 - a.y1);
    let area_b = (b.x2 - b.x1) * (b.y2 - b.y1);
    inter / (area_a + area_b - inter + 1e-6)
}

fn nms(cands: &mut Vec<Cand>, iou_th: f32) -> Vec<Cand> {
    cands.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap());
    let mut keep = Vec::new();
    let mut suppressed = vec![false; cands.len()];
    for i in 0..cands.len() {
        if suppressed[i] {
            continue;
        }
        keep.push(cands[i].clone());
        for j in (i + 1)..cands.len() {
            if suppressed[j] {
                continue;
            }
            if iou(&cands[i], &cands[j]) > iou_th {
                suppressed[j] = true;
            }
        }
    }
    keep
}

// ===== Alignment to 112×112 =====

fn umeyama_similarity(src: &[[f32; 2]; 5], dst: &[[f32; 2]; 5]) -> na::Matrix2x3<f32> {
    let n = 5usize;
    let (mut sx, mut sy, mut dx, mut dy) = (0f32, 0f32, 0f32, 0f32);
    for i in 0..n {
        sx += src[i][0];
        sy += src[i][1];
        dx += dst[i][0];
        dy += dst[i][1];
    }
    let src_mean = na::Vector2::new(sx / n as f32, sy / n as f32);
    let dst_mean = na::Vector2::new(dx / n as f32, dy / n as f32);

    let mut x = na::Matrix2xX::<f32>::zeros(n);
    let mut y = na::Matrix2xX::<f32>::zeros(n);
    for i in 0..n {
        x[(0, i)] = src[i][0] - src_mean.x;
        x[(1, i)] = src[i][1] - src_mean.y;
        y[(0, i)] = dst[i][0] - dst_mean.x;
        y[(1, i)] = dst[i][1] - dst_mean.y;
    }
    let sigma = &y * x.transpose() / n as f32;
    let svd = sigma.svd(true, true);
    let (u, v_t) = (svd.u.unwrap(), svd.v_t.unwrap());
    let mut d = na::Matrix2::<f32>::identity();
    if (u.determinant() * v_t.determinant()) < 0.0 {
        d[(1, 1)] = -1.0;
    }
    let r = &u * d * &v_t;
    let var_x = (x.component_mul(&x)).sum() / n as f32;
    let s = (svd
        .singular_values
        .component_mul(&na::Vector2::new(d[(0, 0)], d[(1, 1)]))
        .sum())
        / var_x;
    let t = dst_mean - s * (r * src_mean);

    let mut m = na::Matrix2x3::<f32>::zeros();
    m[(0, 0)] = s * r[(0, 0)];
    m[(0, 1)] = s * r[(0, 1)];
    m[(0, 2)] = t.x;
    m[(1, 0)] = s * r[(1, 0)];
    m[(1, 1)] = s * r[(1, 1)];
    m[(1, 2)] = t.y;
    m
}

fn align_to_112(img: &DynamicImage, kps: &[[f32; 2]; 5]) -> Result<Vec<u8>> {
    let m = umeyama_similarity(kps, &REF_5PTS);
    // Inverse for sampling
    let a = m[(0, 0)];
    let b = m[(0, 1)];
    let c = m[(0, 2)];
    let d = m[(1, 0)];
    let e = m[(1, 1)];
    let f = m[(1, 2)];
    let det = a * e - b * d;
    let inv_a = e / det;
    let inv_b = -b / det;
    let inv_d = -d / det;
    let inv_e = a / det;
    let inv_c = -(inv_a * c + inv_b * f);
    let inv_f = -(inv_d * c + inv_e * f);

    let rgb = img.to_rgb8();
    let (sw, sh) = (rgb.width() as usize, rgb.height() as usize);
    let mut out = vec![0u8; ALIGNED_W * ALIGNED_H * 3];

    let raw = rgb.into_raw();

    for y in 0..ALIGNED_H {
        for x in 0..ALIGNED_W {
            let sx = inv_a * (x as f32) + inv_b * (y as f32) + inv_c;
            let sy = inv_d * (x as f32) + inv_e * (y as f32) + inv_f;
            for ch in 0..3 {
                let o = (y * ALIGNED_W + x) * 3 + ch;
                out[o] = sample_rgb(&raw, sw, sh, sx, sy, ch).clamp(0.0, 255.0) as u8;
            }
        }
    }
    Ok(out)
}

/// One color channel of an RGB image at a point between pixels. Outside the image is black.
fn sample_rgb(raw: &[u8], width: usize, height: usize, x: f32, y: f32, ch: usize) -> f32 {
    let pixel = |px: isize, py: isize| -> f32 {
        if px < 0 || py < 0 || px >= width as isize || py >= height as isize {
            return 0.0;
        }
        raw[(py as usize * width + px as usize) * 3 + ch] as f32
    };
    let (x0, y0) = (x.floor() as isize, y.floor() as isize);
    let (dx, dy) = (x - x0 as f32, y - y0 as f32);
    let top = pixel(x0, y0) * (1.0 - dx) + pixel(x0 + 1, y0) * dx;
    let bottom = pixel(x0, y0 + 1) * (1.0 - dx) + pixel(x0 + 1, y0 + 1) * dx;
    top * (1.0 - dy) + bottom * dy
}

// ===== Face embedding =====

fn preprocess_recognition(aligned_rgb: &[u8]) -> Array4<f32> {
    let mut x = Array::zeros((1, 3, ALIGNED_H, ALIGNED_W));
    for y in 0..ALIGNED_H {
        for xpix in 0..ALIGNED_W {
            let i = (y * ALIGNED_W + xpix) * 3;
            let r = aligned_rgb[i] as f32;
            let g = aligned_rgb[i + 1] as f32;
            let b = aligned_rgb[i + 2] as f32;
            // SFace takes RGB pixels in the 0..255 range. The model scales them itself.
            x[[0, 0, y, xpix]] = r;
            x[[0, 1, y, xpix]] = g;
            x[[0, 2, y, xpix]] = b;
        }
    }
    x
}
