// Builds the RandomX library (third_party/RandomX, BSD-3-Clause, tevador) from source and links it.
// The file list comes from the library's own CMakeLists.txt (x86-64, Windows/MSVC and Linux/gcc).
use std::path::Path;

fn main() {
    let kok = Path::new("third_party/RandomX/src");
    if !kok.exists() { panic!("RandomX source is missing: git clone https://github.com/tevador/RandomX third_party/RandomX"); }
    let msvc = std::env::var("CARGO_CFG_TARGET_ENV").map(|e| e == "msvc").unwrap_or(false);
    let c = ["argon2_ref.c", "argon2_ssse3.c", "argon2_core.c", "reciprocal.c", "virtual_memory.c", "blake2/blake2b.c"];
    let cpp = ["aes_hash.cpp", "bytecode_machine.cpp", "cpu.cpp", "dataset.cpp", "soft_aes.cpp", "vm_interpreted.cpp", "allocator.cpp", "assembly_generator_x86.cpp", "instruction.cpp", "randomx.cpp", "superscalar.cpp", "vm_compiled.cpp", "vm_interpreted_light.cpp", "blake2_generator.cpp", "instructions_portable.cpp", "virtual_machine.cpp", "vm_compiled_light.cpp", "jit_compiler_x86.cpp"];

    let mut b = cc::Build::new();
    b.include(kok).opt_level(2).warnings(false);
    if !msvc { b.flag("-maes").flag("-mssse3"); }
    for f in c { b.file(kok.join(f)); }
    b.compile("randomx_c");

    let mut b = cc::Build::new();
    b.include(kok).opt_level(2).warnings(false).file(kok.join("argon2_avx2.c"));
    if msvc { b.flag("/arch:AVX2"); } else { b.flag("-mavx2"); }
    b.compile("randomx_avx2");

    let mut b = cc::Build::new();
    b.cpp(true).include(kok).opt_level(2).warnings(false);
    if msvc { b.flag("/EHsc"); } else { b.flag("-maes").flag("-std=c++11"); }
    for f in cpp { b.file(kok.join(f)); }
    b.compile("randomx_cpp");

    let mut b = cc::Build::new();
    b.include(kok).include(kok.join("asm")).warnings(false);
    b.file(kok.join(if msvc { "jit_compiler_x86_static.asm" } else { "jit_compiler_x86_static.S" }));
    b.compile("randomx_asm");

    if msvc { println!("cargo:rustc-link-lib=advapi32"); }
    println!("cargo:rerun-if-changed=build.rs");
}
