// Builds the RandomX library (third_party/RandomX, BSD-3-Clause, tevador) from source.
// The source selection follows third_party/RandomX/CMakeLists.txt.
use std::path::Path;

fn main() {
    let kok = Path::new("third_party/RandomX/src");
    if !kok.exists() {
        panic!("RandomX source is missing: git clone https://github.com/tevador/RandomX third_party/RandomX");
    }

    let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH")
        .expect("Cargo did not provide the target architecture");
    let msvc = std::env::var("CARGO_CFG_TARGET_ENV")
        .map(|env| env == "msvc")
        .unwrap_or(false);

    if target_arch != "x86_64" && target_arch != "aarch64" {
        panic!(
            "Unsupported RandomX target architecture: {target_arch}; supported architectures are x86_64 and aarch64"
        );
    }
    if target_arch == "aarch64" && msvc {
        panic!("RandomX AArch64 builds require a non-MSVC C/C++ toolchain");
    }

    let c = [
        "argon2_ref.c",
        "argon2_ssse3.c",
        "argon2_core.c",
        "reciprocal.c",
        "virtual_memory.c",
        "blake2/blake2b.c",
    ];
    let cpp = [
        "aes_hash.cpp",
        "bytecode_machine.cpp",
        "cpu.cpp",
        "dataset.cpp",
        "soft_aes.cpp",
        "vm_interpreted.cpp",
        "allocator.cpp",
        "assembly_generator_x86.cpp",
        "instruction.cpp",
        "randomx.cpp",
        "superscalar.cpp",
        "vm_compiled.cpp",
        "vm_interpreted_light.cpp",
        "blake2_generator.cpp",
        "instructions_portable.cpp",
        "virtual_machine.cpp",
        "vm_compiled_light.cpp",
    ];

    let mut b = cc::Build::new();
    b.include(kok).opt_level(2).warnings(false);
    for f in c {
        b.file(kok.join(f));
    }
    if target_arch == "aarch64" {
        b.file(kok.join("argon2_avx2.c"))
            .flag("-march=armv8-a+crypto");
    } else if !msvc {
        b.flag("-maes").flag("-mssse3");
    }
    b.compile("randomx_c");

    if target_arch == "x86_64" {
        let mut b = cc::Build::new();
        b.include(kok)
            .opt_level(2)
            .warnings(false)
            .file(kok.join("argon2_avx2.c"));
        if msvc {
            b.flag("/arch:AVX2");
        } else {
            b.flag("-mavx2");
        }
        b.compile("randomx_avx2");
    }

    let mut b = cc::Build::new();
    b.cpp(true).include(kok).opt_level(2).warnings(false);
    for f in cpp {
        b.file(kok.join(f));
    }
    if target_arch == "x86_64" {
        b.file(kok.join("jit_compiler_x86.cpp"));
        if msvc {
            b.flag("/EHsc");
        } else {
            b.flag("-maes").flag("-std=c++11");
        }
    } else {
        b.file(kok.join("jit_compiler_a64.cpp"))
            .flag("-march=armv8-a+crypto")
            .flag("-std=c++11");
        if has_aarch64_hwcap_header() {
            b.define("HAVE_HWCAP", None);
        }
    }
    b.compile("randomx_cpp");

    let mut b = cc::Build::new();
    b.include(kok).include(kok.join("asm")).warnings(false);
    if target_arch == "x86_64" {
        b.file(kok.join(if msvc {
            "jit_compiler_x86_static.asm"
        } else {
            "jit_compiler_x86_static.S"
        }));
    } else {
        b.file(kok.join("jit_compiler_a64_static.S"))
            .flag("-march=armv8-a+crypto");
    }
    b.compile("randomx_asm");

    if msvc {
        println!("cargo:rustc-link-lib=advapi32");
    }
    println!("cargo:rerun-if-changed=build.rs");
}

fn has_aarch64_hwcap_header() -> bool {
    let out_dir = std::env::var_os("OUT_DIR").expect("Cargo did not provide OUT_DIR");
    let probe = Path::new(&out_dir).join("randomx_hwcap_header_probe.c");
    std::fs::write(&probe, "#include <asm/hwcap.h>\nint main(void) { return 0; }\n")
        .expect("failed to write the RandomX HWCAP header probe");

    // Match RandomX's CMake check_include_file(asm/hwcap.h HAVE_HWCAP).
    let compiler = cc::Build::new().get_compiler();
    compiler
        .to_command()
        .arg("-fsyntax-only")
        .arg(probe)
        .output()
        .expect("failed to run the C compiler for the RandomX HWCAP header probe")
        .status
        .success()
}
