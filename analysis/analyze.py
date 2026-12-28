from pathlib import Path
import re
import pandas as pd
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

root = Path(__file__).resolve().parents[1]
results = root / "results"
output = root / "analysis"
output.mkdir(exist_ok=True)

final = max(
    results.glob("v8_final_*"),
    key=lambda p: p.stat().st_mtime
)

folders = {
    "Original": results / "baseline",
    "Fixed": final
}

stages = {
    "thrc_keygen": "KeyGen",
    "thrc_sign_1": "Round 1",
    "thrc_sign_2": "Round 2",
    "thrc_sign_3": "Round 3",
    "thrc_combine": "Combine",
    "thrc_verify": "Verify"
}

configs = [
    "2/2/3", "3/2/3", "4/4/4",
    "16/16/16", "64/64/64"
]

rows = []

for version, folder in folders.items():
    print("Reading:", version, folder)

    for file in sorted(folder.glob("*_run_*.txt")):
        match = re.fullmatch(
            r"(\d+)_(\d+)_(\d+)_run_(\d+)",
            file.stem
        )

        if not match:
            continue

        active, threshold, total, run = map(
            int, match.groups()
        )

        s = file.read_text()
        lines = set(s.splitlines())

        success = (
            "Verify OK." in lines
            and not any(
                x.startswith("FAIL:")
                for x in lines
            )
            and not any(
                x.startswith("EXIT code=")
                and x != "EXIT code=0"
                for x in lines
            )
        )

        if version == "Fixed":
            success = success and all(
                f"DIAG {stage}=PASS" in lines
                for stage in (
                    "combine", "pre",
                    "decode", "post"
                )
            )

        row = {
            "version": version,
            "config": f"{active}/{threshold}/{total}",
            "active": active,
            "threshold": threshold,
            "total": total,
            "run": run,
            "success": int(success)
        }

        for name, divisor, ms, cycles in re.findall(
            r"^\[CLK\]\s+(\w+)\((\d+)\)"
            r"\s+([\d.]+)\s+ms"
            r"\s+([\d.]+)\s+Mcyc",
            s, re.M
        ):
            if name in stages:
                stage = stages[name]
                row[stage + "_ms"] = float(ms)
                row[stage + "_Mcyc"] = float(cycles)
                row[stage + "_divisor"] = int(divisor)

        for label, column in [
            ("vk", "public_key_bytes"),
            ("sk", "secret_total_bytes"),
            ("sig", "signature_bytes")
        ]:
            m = re.search(
                rf"^\[SIZ\]\s+\|{label}\|"
                rf"\s*=\s*(\d+)",
                s, re.M
            )
            if m:
                row[column] = int(m.group(1))

        m = re.search(
            r"^\[SIZ\]\s+\|ctrb\|/T\s*="
            r"\s*(\d+)\s*\+\s*(\d+)"
            r"\s*\+\s*(\d+)\s*=\s*(\d+)",
            s, re.M
        )

        if m:
            for col, val in zip(
                ["r1_bytes", "r2_bytes",
                 "r3_bytes", "communication_bytes"],
                m.groups()
            ):
                row[col] = int(val)

        rows.append(row)

df = pd.DataFrame(rows)

if df.empty:
    raise SystemExit("No experiment records found.")

df.to_csv(
    output / "all_results.csv", index=False
)

rates = (
    df.groupby(["version", "config"])["success"]
    .agg(tests="count", passed="sum", rate="mean")
)

rates["failed"] = rates["tests"] - rates["passed"]
rates["rate_percent"] = rates["rate"] * 100

rates.to_csv(output / "success_rates.csv")

valid = df[df["success"] == 1].copy()

metrics = [
    name + "_ms" for name in stages.values()
] + [
    name + "_Mcyc" for name in stages.values()
] + [
    "public_key_bytes",
    "signature_bytes",
    "secret_total_bytes",
    "communication_bytes"
]

missing = [m for m in metrics if m not in valid]

if missing:
    raise SystemExit(
        "Missing required fields: " + str(missing)
    )

stats = (
    valid.groupby(["version", "config"])[metrics]
    .agg(["count", "mean", "median", "std", "min", "max"])
)

stats.to_csv(output / "performance_summary.csv")

fixed = valid[valid["version"] == "Fixed"]

mean = (
    fixed.groupby("config")
    .mean(numeric_only=True)
    .reindex(configs)
)

plt.rcParams.update({
    "font.size": 11,
    "figure.dpi": 150
})

def save(name):
    plt.tight_layout()
    plt.savefig(
        output / name,
        dpi=200, bbox_inches="tight"
    )
    plt.close()

# Figure 1: functional success rate
ax = (
    rates["rate_percent"].unstack("version")
    .reindex(configs).plot(kind="bar")
)
ax.set_ylabel("Success rate (%)")
ax.set_xlabel("Active / Threshold / Total")
ax.set_ylim(0, 110)
ax.set_title("Functional Success Rate")
plt.xticks(rotation=0)
save("01_success_rate.png")

# Figure 2: signing rounds
plt.figure(figsize=(8, 5))
for stage in ["Round 1", "Round 2", "Round 3"]:
    plt.plot(
        configs, mean[stage + "_ms"],
        marker="o", label=stage
    )
plt.xlabel("Active / Threshold / Total")
plt.ylabel("Reported time (ms)")
plt.title("Signing Round Performance")
plt.legend()
plt.grid(alpha=0.25)
save("02_round_performance.png")

# Figure 3: round cost distribution
mean[
    ["Round 1_ms", "Round 2_ms", "Round 3_ms"]
].plot(kind="bar", stacked=True)
plt.xlabel("Active / Threshold / Total")
plt.ylabel("Reported time (ms)")
plt.title("Signing Round Cost Distribution")
plt.xticks(rotation=0)
save("03_round_distribution.png")

# Figure 4: combine and verify
mean[
    ["Combine_ms", "Verify_ms"]
].plot(kind="bar")
plt.xlabel("Active / Threshold / Total")
plt.ylabel("Reported time (ms)")
plt.title("Combine and Verify Performance")
plt.xticks(rotation=0)
save("04_combine_verify.png")

# Figure 5: signature size
plt.figure(figsize=(8, 5))
plt.boxplot([
    fixed.loc[
        fixed["config"] == c, "signature_bytes"
    ].dropna().values
    for c in configs
])
plt.xticks(range(1, 6), configs)
plt.ylabel("Signature size (bytes)")
plt.xlabel("Active / Threshold / Total")
plt.title("Signature Size Distribution")
save("05_signature_size.png")

# Figure 6: serialized contribution size
plt.figure(figsize=(8, 5))
plt.plot(
    configs, mean["communication_bytes"],
    marker="o"
)
plt.ylabel("Serialized contribution (bytes/signer)")
plt.xlabel("Active / Threshold / Total")
plt.title("Contribution Size per Signer")
plt.grid(alpha=0.25)
save("06_communication.png")

print("\n===== Analysis Summary =====")
print("Total records:", len(df))
print(df.groupby("version")["success"]
      .agg(tests="count", passed="sum"))
print("\nSuccess rates:")
print(rates[["tests", "passed", "rate_percent"]])
print("\nFixed version average performance:")
print(mean[
    ["KeyGen_ms", "Round 1_ms", "Round 2_ms",
     "Round 3_ms", "Combine_ms", "Verify_ms",
     "signature_bytes", "communication_bytes"]
].round(4).to_string())

print("\nResults saved to:", output)
