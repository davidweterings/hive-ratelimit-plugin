"""Verify the build graph, including transitive deps, for each supported installation."""

import subprocess

providers = {
    "aws-iam": {"aws-config", "aws-credential-types", "aws-sigv4"},
    "azure-entra": {"azure_core", "azure_identity"},
    "gcp-iam": {"google-cloud-auth"},
}
sdks = set.union(*providers.values())
for feature, expected in {
    "": set(),
    "redis": {"redis"},
    **{name: {"redis"} | crates for name, crates in providers.items()},
    "cloud-auth": {"redis"} | sdks,
}.items():
    command = ["cargo", "tree", "--locked", "--color", "never", "--prefix", "none",
               "--edges", "normal,build", "--features", feature]
    lines = subprocess.check_output(command, text=True).splitlines()
    actual = {line.split()[0] for line in lines if line} & ({"redis"} | sdks)
    if actual != expected:
        raise SystemExit(f"{feature or 'default'} expected {sorted(expected)}, got {sorted(actual)}")
    print(f"{feature or 'default'} includes {', '.join(sorted(actual)) or 'no Redis or cloud SDK'}")
