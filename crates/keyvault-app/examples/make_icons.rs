//! Render the logo SVGs (`assets/logo.svg`, `assets/logo-16.svg` for 16 px) into the files the
//! app uses: `assets/keyvault.ico` (16, 24, 32, 48, 256 px; for the exe in GT-221) and
//! `assets/logo-256.png` (window and taskbar icon). With an output directory argument it also
//! writes one PNG per size and a preview sheet there.
//!
//! `cargo run -p keyvault-app --example make_icons -- [preview-dir]`

use std::path::{Path, PathBuf};

use resvg::{tiny_skia, usvg};

const SIZES: [u32; 5] = [16, 24, 32, 48, 256];

fn render(svg: &Path, size: u32) -> tiny_skia::Pixmap {
    let data = std::fs::read(svg).unwrap();
    let tree = usvg::Tree::from_data(&data, &usvg::Options::default()).unwrap();
    let mut pm = tiny_skia::Pixmap::new(size, size).unwrap();
    let s = size as f32 / tree.size().width();
    resvg::render(
        &tree,
        tiny_skia::Transform::from_scale(s, s),
        &mut pm.as_mut(),
    );
    pm
}

/// ICO with PNG-compressed images (supported since Windows Vista).
fn ico(images: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut out = vec![0, 0, 1, 0];
    out.extend((images.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * images.len() as u32;
    for (size, png) in images {
        let b = if *size >= 256 { 0 } else { *size as u8 };
        out.extend([b, b, 0, 0]);
        out.extend(1u16.to_le_bytes()); // planes
        out.extend(32u16.to_le_bytes()); // bits per pixel
        out.extend((png.len() as u32).to_le_bytes());
        out.extend(offset.to_le_bytes());
        offset += png.len() as u32;
    }
    for (_, png) in images {
        out.extend(png);
    }
    out
}

fn main() {
    let assets = Path::new(env!("CARGO_MANIFEST_DIR")).join("assets");
    let preview: Option<PathBuf> = std::env::args().nth(1).map(PathBuf::from);
    if let Some(p) = &preview {
        std::fs::create_dir_all(p).unwrap();
    }
    let mut images = Vec::new();
    let mut pixmaps = Vec::new();
    for size in SIZES {
        let src = if size <= 16 {
            "logo-16.svg"
        } else {
            "logo.svg"
        };
        let pm = render(&assets.join(src), size);
        let png = pm.encode_png().unwrap();
        if let Some(p) = &preview {
            std::fs::write(p.join(format!("logo-{size}.png")), &png).unwrap();
        }
        if size == 256 {
            std::fs::write(assets.join("logo-256.png"), &png).unwrap();
        }
        images.push((size, png));
        pixmaps.push(pm);
    }
    std::fs::write(assets.join("keyvault.ico"), ico(&images)).unwrap();

    if let Some(p) = &preview {
        // Preview sheet: every size at 1:1 on light and dark backgrounds, then the small sizes
        // enlarged 4x (nearest neighbour) to show their pixels.
        let pad = 24u32;
        let w = SIZES.iter().map(|s| s + pad).sum::<u32>() + pad;
        let big = 4u32;
        let small: Vec<u32> = SIZES.iter().copied().filter(|s| *s <= 48).collect();
        let w = w.max(small.iter().map(|s| s * big + pad).sum::<u32>() + pad);
        let h = (256 + 2 * pad) * 2 + 48 * big + 2 * pad;
        let mut sheet = tiny_skia::Pixmap::new(w, h).unwrap();
        sheet.fill(tiny_skia::Color::from_rgba8(0xf4, 0xf6, 0xf9, 0xff));
        let mut dark = tiny_skia::Paint::default();
        dark.set_color_rgba8(0x20, 0x24, 0x2c, 0xff);
        let row_h = 256 + 2 * pad;
        sheet.fill_rect(
            tiny_skia::Rect::from_xywh(0.0, row_h as f32, w as f32, row_h as f32).unwrap(),
            &dark,
            tiny_skia::Transform::identity(),
            None,
        );
        let paint = tiny_skia::PixmapPaint::default();
        for row in 0..2u32 {
            let mut x = pad;
            for (pm, size) in pixmaps.iter().zip(SIZES) {
                let y = row * row_h + pad + (256 - size) / 2;
                sheet.draw_pixmap(
                    x as i32,
                    y as i32,
                    pm.as_ref(),
                    &paint,
                    tiny_skia::Transform::identity(),
                    None,
                );
                x += size + pad;
            }
        }
        let mut x = pad;
        let paint = tiny_skia::PixmapPaint {
            quality: tiny_skia::FilterQuality::Nearest,
            ..Default::default()
        };
        for (pm, size) in pixmaps.iter().zip(SIZES).filter(|(_, s)| *s <= 48) {
            let y = 2 * row_h + pad;
            sheet.draw_pixmap(
                0,
                0,
                pm.as_ref(),
                &paint,
                tiny_skia::Transform::from_scale(big as f32, big as f32)
                    .post_translate(x as f32, y as f32),
                None,
            );
            x += size * big + pad;
        }
        sheet.save_png(p.join("logo-preview.png")).unwrap();
    }
    println!("wrote {}", assets.join("keyvault.ico").display());
}
