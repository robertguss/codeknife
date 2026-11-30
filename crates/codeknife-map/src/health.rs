//! Overall repository health score and grade calculation for Garden Map headers.

pub(crate) fn compute_map_health(
    (errors, warnings, infos): (usize, usize, usize),
    loc: usize,
) -> (f32, String) {
    let kloc = (loc as f32 / 1000.0).max(1.0);
    let pts = (errors as f32 * 14.0) + (warnings as f32 * 4.5) + (infos as f32 * 0.4);
    let raw = 100.0 - ((pts / kloc) * 1.2 + ((errors as f32) / kloc.sqrt()) * 4.5);
    let mut score = (raw.clamp(0.0, 100.0) * 10.0).round() / 10.0;
    if errors > 0 {
        score = score.min(89.9);
    }
    const GRADES: &[(f32, &str)] = &[
        (97.0, "A+"),
        (93.0, "A"),
        (90.0, "A-"),
        (87.0, "B+"),
        (83.0, "B"),
        (80.0, "B-"),
        (75.0, "C+"),
        (70.0, "C"),
        (60.0, "D"),
    ];
    let grade = GRADES
        .iter()
        .find(|&&(min, _)| score >= min)
        .map_or("F", |&(_, g)| g);
    (score, grade.to_string())
}
