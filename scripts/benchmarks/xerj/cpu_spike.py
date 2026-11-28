"""Build a CPU-only daemon variant in a detached checkout; leave product defaults intact."""
import argparse
import json
import shutil
import subprocess

from run import CACHE, FLAGS, CPU_MODELS, execute, sha, write_json

BASE = "b279064c6791e9b9803e628f6b248877094a1759"
LAUNCH = "crates/sandbox-vmm/src/launch.rs"
MODELS = {profile: model for profile, model in CPU_MODELS.items() if model}


def patch_launch(source, profile):
    model = MODELS[profile]
    old = '                args.push("q35".into());\n'
    new = old + ('                // Benchmark-only CPU selection; generated in an isolated checkout.\n'
                 '                if self.accelerator == Accelerator::Tcg {\n'
                 '                    args.push("-cpu".into());\n'
                 f'                    args.push("{model}".into());\n'
                 '                }\n')
    assertion = '        assert!(!args.contains(&"-cpu".to_owned()));'
    if source.count(old) != 1 or source.count(assertion) != 1:
        raise ValueError("Pinned launch source drifted; refuse an ambiguous CPU patch")
    return source.replace(old, new).replace(assertion,
        f'        assert!(args.windows(2).any(|w| w == ["-cpu", "{model}"]));')


def build(profile):
    worktree = CACHE / "cpu-source"
    target = CACHE / "cpu-target"
    if worktree.resolve().parent != CACHE.resolve():
        raise ValueError("CPU checkout escaped the spike cache")
    if not worktree.exists():
        execute(["git", "worktree", "add", "--detach", worktree, BASE])
    if execute(["git", "rev-parse", "HEAD"], cwd=worktree).stdout.strip() != BASE:
        raise ValueError("Unexpected CPU checkout revision")
    source = execute(["git", "show", f"{BASE}:{LAUNCH}"]).stdout
    current = (worktree / LAUNCH).read_text(encoding="utf-8")
    if current not in [source] + [patch_launch(source, p) for p in MODELS]:
        raise ValueError("CPU checkout has unrelated launch edits")
    dirty = execute(["git", "status", "--porcelain", "--untracked-files=all"], cwd=worktree).stdout.splitlines()
    if any(line != f" M {LAUNCH}" for line in dirty):
        raise ValueError(f"CPU checkout has unrelated changes: {dirty}")
    patched = patch_launch(source, profile)
    (worktree / LAUNCH).write_text(patched, encoding="utf-8", newline="\n")
    subprocess.run(["cargo", "build", "--locked", "--offline", "--release", "-j", "6",
                    "-p", "sandboxd", "--target-dir", str(target)], cwd=worktree,
                   check=True, creationflags=FLAGS)
    output = CACHE / "bin" / f"sandboxd-{profile}.exe"
    output.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(target / "release/sandboxd.exe", output)
    manifest = {
        "runtime_base": BASE, "cpu_profile": profile, "qemu_cpu_model": MODELS[profile],
        "daemon_sha256": sha(output.read_bytes()), "launch_original_sha256": sha(source.encode()),
        "launch_patched_sha256": sha(patched.encode()),
        "cargo_lock_sha256": sha((worktree / "Cargo.lock").read_bytes()),
        "rustc": execute(["rustc", "-Vv"]).stdout,
        "patch": execute(["git", "diff", "--no-ext-diff", "--", LAUNCH], cwd=worktree).stdout,
    }
    write_json(CACHE / "bin" / f"cpu-{profile}.json", manifest)
    print(json.dumps({k: v for k, v in manifest.items() if k not in {"patch", "rustc"}}, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("profile", choices=MODELS)
    build(parser.parse_args().profile)
