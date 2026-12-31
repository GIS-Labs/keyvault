//! A global allocator that wipes every heap block before giving it back.
//!
//! [`zeroize::Zeroizing`] only covers values keyvault itself owns. Plaintext also passes
//! through buffers that belong to libraries — keepass-rs while decrypting and serialising the
//! XML, Slint's `SharedString` for every text shown or typed, `String`s the standard library
//! makes while formatting — and through the old block a `Vec` or `String` leaves behind when it
//! grows. With this allocator installed (`#[global_allocator]` in `main.rs`), every block the
//! Rust code of the process frees is overwritten with zeros first, through
//! [`zeroize`]'s volatile writes so the compiler cannot drop the "dead" stores.
//!
//! What it cannot reach:
//! * memory that is still allocated — live values, which `Zeroizing` and locking handle;
//! * copies on the stack and in registers;
//! * memory managed outside Rust's allocator: the Windows clipboard, IME and window-message
//!   buffers, the renderer's glyph / GPU caches, the C runtime of native libraries;
//! * pages the OS swapped to the page file, and crash dumps;
//! * memory at process exit, which the OS reclaims without a `dealloc` (Windows hands pages
//!   to other processes only after zeroing them).

use std::alloc::{GlobalAlloc, Layout, System};

use zeroize::Zeroize;

/// [`System`] plus wiping on `dealloc` and `realloc`.
#[derive(Debug, Default, Clone, Copy)]
pub struct ZeroizingAlloc;

/// Overwrite `len` bytes at `ptr` with zeros (volatile, not optimised away).
///
/// # Safety
/// `ptr` must be valid for writes of `len` bytes.
pub unsafe fn wipe(ptr: *mut u8, len: usize) {
    if len > 0 {
        // SAFETY: the caller guarantees `ptr` is valid for `len` bytes.
        unsafe { std::slice::from_raw_parts_mut(ptr, len) }.zeroize();
    }
}

// SAFETY: every method forwards to `System` with the same layouts; `dealloc` only writes to
// the block it is about to free, and `realloc` allocates, copies and frees through `System`
// with layouts that satisfy `GlobalAlloc::realloc`'s contract.
unsafe impl GlobalAlloc for ZeroizingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe {
            wipe(ptr, layout.size());
            System.dealloc(ptr, layout);
        }
    }

    /// Always moves to a new block, so the old one is wiped instead of being released (or
    /// shrunk) by `System::realloc` with the old contents still in it.
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        unsafe {
            // SAFETY: the caller guarantees new_size, rounded up to align, does not overflow.
            let new_layout = Layout::from_size_align_unchecked(new_size, layout.align());
            let new = System.alloc(new_layout);
            if !new.is_null() {
                std::ptr::copy_nonoverlapping(ptr, new, layout.size().min(new_size));
                self.dealloc(ptr, layout);
            }
            new
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wipe_zeroes_the_block() {
        let a = ZeroizingAlloc;
        let layout = Layout::from_size_align(64, 8).unwrap();
        unsafe {
            let p = a.alloc(layout);
            assert!(!p.is_null());
            std::ptr::write_bytes(p, 0xAB, 64);
            wipe(p, 64);
            assert!(std::slice::from_raw_parts(p, 64).iter().all(|&b| b == 0));
            a.dealloc(p, layout);
        }
    }

    #[test]
    fn realloc_keeps_the_contents_growing_and_shrinking() {
        let a = ZeroizingAlloc;
        let layout = Layout::from_size_align(16, 16).unwrap();
        unsafe {
            let p = a.alloc(layout);
            for i in 0..16 {
                *p.add(i) = i as u8 + 1;
            }
            let q = a.realloc(p, layout, 4096);
            assert!(!q.is_null());
            assert_eq!(q as usize % 16, 0, "alignment is kept");
            let got: Vec<u8> = std::slice::from_raw_parts(q, 16).to_vec();
            assert_eq!(got, (1..=16).collect::<Vec<u8>>());
            let big = Layout::from_size_align(4096, 16).unwrap();
            let r = a.realloc(q, big, 8);
            assert_eq!(std::slice::from_raw_parts(r, 8), &[1, 2, 3, 4, 5, 6, 7, 8]);
            a.dealloc(r, Layout::from_size_align(8, 16).unwrap());
        }
    }
}
