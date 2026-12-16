#[allow(dead_code)]
mod labels;
#[allow(dead_code)]
mod visibility;

fn main() {
    for a in 0..4u32 {
        for b in 0..4u32 {
            println!(
                "{} {}",
                labels::within_limit(a.into(), b.into()),
                labels::join_label(a.into(), b.into())
            );
        }
    }
    for mask in 0..32 {
        let bit = |n: u32| mask & (1 << n) != 0;
        println!(
            "{:?}",
            visibility::check_record(bit(4), bit(3), bit(2), bit(1), bit(0))
        );
    }
    for mask in 0..4 {
        println!("{:?}", visibility::disclose(mask & 2 != 0, mask & 1 != 0));
    }
}
