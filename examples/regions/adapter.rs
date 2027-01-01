// SPDX-License-Identifier: GPL-3.0-only
//! Safe boundary for the signatures audited in this example. All slices
//! refer to ordinary RAM. Raw pointers never escape the synchronous call.
unsafe extern "C" {
    pub(super) fn copy_checked(
        s: *const u8,
        r: usize,
        d: *mut u8,
        w: usize,
        present: u64,
        offset: u64,
        n: u64,
    ) -> u64;
    pub(super) fn copy_message(
        desc: *const u8,
        available: usize,
        s: *const u8,
        r: usize,
        d: *mut u8,
        w: usize,
        present: u64,
    ) -> u64;
    pub(super) fn record_sample(
        desc: *const u8,
        available: usize,
        d: *mut u8,
        w: usize,
        present: u64,
    ) -> u64;
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    OutsideAllocation,
    DescriptorAlias,
    Misaligned,
}

fn aligned(desc: &[u8]) -> Result<(), Error> {
    if !desc.is_empty() && !desc.as_ptr().cast::<u64>().is_aligned() {
        Err(Error::Misaligned)
    } else {
        Ok(())
    }
}

fn grant(destination: Option<&mut [u8]>) -> (*mut u8, usize, u64) {
    match destination {
        Some(bytes) => (bytes.as_mut_ptr(), bytes.len(), 1),
        None => (std::ptr::null_mut(), 0, 0),
    }
}

pub fn copy(src: &[u8], destination: Option<&mut [u8]>, offset: u64, n: u64) -> u64 {
    let (ptr, width, present) = grant(destination);
    // SAFETY: the two independent borrows cover their full extents. A missing
    // grant is never dereferenced, even for an empty copy.
    unsafe { copy_checked(src.as_ptr(), src.len(), ptr, width, present, offset, n) }
}

pub fn message(desc: &[u8], src: &[u8], destination: Option<&mut [u8]>) -> Result<u64, Error> {
    aligned(desc)?;
    // Shared borrows can overlap one another. Keep descriptor storage
    // separate even when both read-only windows came from one allocation.
    let a = desc.as_ptr_range();
    let b = src.as_ptr_range();
    if !desc.is_empty() && !src.is_empty() && a.start < b.end && b.start < a.end {
        return Err(Error::DescriptorAlias);
    }
    let (ptr, width, present) = grant(destination);
    // SAFETY: read-only slices stay live and separate from the exclusive
    // borrow. Only the checked descriptor prefix is passed.
    Ok(unsafe {
        copy_message(
            desc.as_ptr(),
            desc.len(),
            src.as_ptr(),
            src.len(),
            ptr,
            width,
            present,
        )
    })
}

pub fn record(desc: &[u8], destination: Option<&mut [u8]>) -> Result<u64, Error> {
    aligned(desc)?;
    let (ptr, width, present) = grant(destination);
    // SAFETY: aligned descriptor and exclusive destination are disjoint.
    Ok(unsafe { record_sample(desc.as_ptr(), desc.len(), ptr, width, present) })
}

#[derive(Clone, Copy)]
pub struct Windows {
    pub source: (usize, usize),
    pub target: (usize, usize),
    pub present: bool,
}

impl Windows {
    fn pointers(self, arena: &mut [u8]) -> Result<(*const u8, *mut u8), Error> {
        for (start, size) in [self.source, self.target] {
            if start > arena.len() || size > arena.len() - start {
                return Err(Error::OutsideAllocation);
            }
        }
        let base = arena.as_mut_ptr();
        // SAFETY: both offsets are within or one past the same allocation.
        // Do not create simultaneous shared and unique sub-slices here.
        Ok(unsafe { (base.add(self.source.0), base.add(self.target.0)) })
    }

    pub fn message_in(self, arena: &mut [u8], desc: &[u8]) -> Result<u64, Error> {
        aligned(desc)?;
        let (s, d) = self.pointers(arena)?;
        // SAFETY: single owner, both windows validated, descriptor separate.
        // The audited function checks actual overlap, including unused source.
        Ok(unsafe {
            copy_message(
                desc.as_ptr(),
                desc.len(),
                s,
                self.source.1,
                d,
                self.target.1,
                u64::from(self.present),
            )
        })
    }

    pub fn copy_in(self, arena: &mut [u8], offset: u64, n: u64) -> Result<u64, Error> {
        let (s, d) = self.pointers(arena)?;
        // SAFETY: same ownership and raw pointer conditions as message_in.
        Ok(unsafe {
            copy_checked(
                s,
                self.source.1,
                d,
                self.target.1,
                u64::from(self.present),
                offset,
                n,
            )
        })
    }
}
