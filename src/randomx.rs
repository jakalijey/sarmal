//! Minimal binding to tevador/RandomX (light mode: about 256 MB of memory per key).
//! The library is compiled from source by build.rs (third_party/RandomX, BSD-3-Clause).
use std::os::raw::{c_int, c_void};

#[repr(C)] struct Cache { _a: [u8; 0] }
#[repr(C)] struct Dataset { _a: [u8; 0] }
#[repr(C)] struct Vm { _a: [u8; 0] }

extern "C" {
    fn randomx_get_flags() -> c_int;
    fn randomx_alloc_cache(flags: c_int) -> *mut Cache;
    fn randomx_init_cache(cache: *mut Cache, key: *const c_void, len: usize);
    fn randomx_release_cache(cache: *mut Cache);
    fn randomx_create_vm(flags: c_int, cache: *mut Cache, dataset: *mut Dataset) -> *mut Vm;
    fn randomx_destroy_vm(vm: *mut Vm);
    fn randomx_calculate_hash(vm: *mut Vm, input: *const c_void, len: usize, output: *mut c_void);
}

/// A RandomX virtual machine keyed with `key`. Building one fills a 256 MB cache from the key
/// (a few hundred milliseconds); that cost is what makes every key guess expensive.
pub struct Machine { vm: *mut Vm, cache: *mut Cache }

impl Machine {
    pub fn new(key: &[u8]) -> Option<Machine> {
        unsafe {
            let flags = randomx_get_flags();
            let cache = randomx_alloc_cache(flags);
            if cache.is_null() { return None; }
            randomx_init_cache(cache, key.as_ptr() as *const c_void, key.len());
            let vm = randomx_create_vm(flags, cache, std::ptr::null_mut());
            if vm.is_null() { randomx_release_cache(cache); return None; }
            Some(Machine { vm, cache })
        }
    }
    pub fn hash(&mut self, input: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        unsafe { randomx_calculate_hash(self.vm, input.as_ptr() as *const c_void, input.len(), out.as_mut_ptr() as *mut c_void) };
        out
    }
}
impl Drop for Machine {
    fn drop(&mut self) { unsafe { randomx_destroy_vm(self.vm); randomx_release_cache(self.cache); } }
}
