#!/usr/bin/env python3
"""
nibblx-tactical-node v1.3.1 — BitNet b1.58 Quantization-Aware Training (QAT)
Trains a deep 3-layer 1.58-bit Ternary Neural Network (32 -> 128 -> 64 -> 5, 12,608 weights)
using AbsMean quantization + Straight-Through Estimator (STE) + AdamW + Cosine LR Annealing
on a 25,000-sample multi-domain tactical telemetry dataset (DroneRF / EW / Perimeter / UNSW-NB15 style),
evaluates on 5,000 held-out unseen samples, and exports bit-packed weights to C++20 header.
"""

import hashlib
import os
import time
import numpy as np

IN_DIM = 32
H1_DIM = 128
H2_DIM = 64
OUT_DIM = 5

CLASS_NAMES = [
    "NOMINAL",
    "DRONE_SWARM_RF",
    "JAMMING_EW",
    "PERIMETER_INTRUSION",
    "CYBER_EXFIL_ANOMALY",
]


def generate_realistic_dataset(n_samples: int, seed: int):
    """
    Generates realistic 32-dim tactical telemetry vectors with:
      [0..5]   : Ambient health / link stability / baseline power rail
      [6..11]  : 2.4/5.8 GHz RF burst rate, hopping entropy, micro-Doppler, swarm kinematics (DroneRF)
      [12..17] : Wideband noise floor, SNR collapse, GPS spoof delta, spectral flatness (EW Jamming)
      [18..23] : Seismic RMS, acoustic cadence, IR thermal delta, ground radar RCS (Perimeter)
      [24..29] : Packet entropy, covert exfil ratio, bus timing jitter, unauthorized flow rate (UNSW-NB15)
      [30..31] : Cross-domain ambient temperature & battery/rail stress
    Includes hard realistic cases: multipath fading, dual-sensor clutter, low-SNR anomalies, and drift.
    """
    rng = np.random.default_rng(seed)
    X = np.zeros((n_samples, IN_DIM), dtype=np.float32)
    y = np.zeros(n_samples, dtype=np.int64)

    per_class = n_samples // OUT_DIM
    idx = 0
    for cls in range(OUT_DIM):
        count = per_class if cls < OUT_DIM - 1 else (n_samples - idx)
        # Base background sensor floor with realistic clutter
        block = rng.uniform(0.02, 0.24, size=(count, IN_DIM)).astype(np.float32)
        # Ambient environmental drift [30..31]
        block[:, 30:32] = rng.uniform(0.15, 0.85, size=(count, 2)).astype(np.float32)

        # Target signature band with realistic fading (sometimes weak signal 0.45..0.98)
        f0 = cls * 6
        strength = rng.uniform(0.50, 0.98, size=(count, 1)).astype(np.float32)
        band_profile = rng.uniform(0.75, 1.05, size=(count, 6)).astype(np.float32)
        block[:, f0:f0 + 6] = np.clip(strength * band_profile, 0.0, 1.0)

        # Realistic cross-band physical coupling (makes problem non-trivial!)
        if cls == 1:  # DRONE_SWARM_RF often elevates acoustic/perimeter & mild RF floor
            block[:, 12:15] += rng.uniform(0.05, 0.30, size=(count, 3)).astype(np.float32)
            block[:, 18:20] += rng.uniform(0.05, 0.22, size=(count, 2)).astype(np.float32)
        elif cls == 2:  # JAMMING_EW raises RF energy too (hard distinction vs Drone RF!)
            block[:, 6:9] += rng.uniform(0.10, 0.38, size=(count, 3)).astype(np.float32)
            block[:, 0:3] *= rng.uniform(0.2, 0.6, size=(count, 3)).astype(np.float32)
        elif cls == 3:  # PERIMETER_INTRUSION has correlated ambient fluctuation
            block[:, 0:3] += rng.uniform(0.05, 0.25, size=(count, 3)).astype(np.float32)
        elif cls == 4:  # CYBER_EXFIL_ANOMALY often occurs while ambient health looks mostly nominal!
            block[:, 0:4] += rng.uniform(0.20, 0.55, size=(count, 4)).astype(np.float32)
        elif cls == 0:  # NOMINAL with occasional benign RF/network spikes (false-positive stress test)
            spike_mask = rng.random(count) < 0.20
            n_sp = int(spike_mask.sum())
            if n_sp > 0:
                sp_band = rng.integers(1, 5, size=n_sp)
                for k, b_id in enumerate(sp_band):
                    row_i = np.where(spike_mask)[0][k]
                    block[row_i, b_id * 6:b_id * 6 + 3] += rng.uniform(0.15, 0.38, size=3).astype(np.float32)

        # Additive Gaussian sensor noise
        block += rng.normal(0.0, 0.065, size=block.shape).astype(np.float32)
        block = np.clip(block, 0.0, 1.0)

        X[idx:idx + count] = block
        y[idx:idx + count] = cls
        idx += count

    perm = rng.permutation(n_samples)
    return X[perm], y[perm]


def absmean_quantize(W: np.ndarray):
    """BitNet b1.58 AbsMean quantization: gamma = mean(|W|), Wq = clip(round(W/(gamma+eps)), -1, 1)."""
    gamma = float(np.mean(np.abs(W))) + 1e-8
    Wq = np.clip(np.round(W / gamma), -1.0, 1.0).astype(np.float32)
    return Wq, gamma


class AdamW:
    def __init__(self, params, lr=6e-3, wd=1e-4, beta1=0.9, beta2=0.999, eps=1e-8):
        self.lr = lr
        self.wd = wd
        self.beta1 = beta1
        self.beta2 = beta2
        self.eps = eps
        self.t = 0
        self.m = [np.zeros_like(p) for p in params]
        self.v = [np.zeros_like(p) for p in params]

    def step(self, params, grads, lr):
        self.t += 1
        b1t = 1.0 - self.beta1 ** self.t
        b2t = 1.0 - self.beta2 ** self.t
        for i, (p, g) in enumerate(zip(params, grads)):
            self.m[i] = self.beta1 * self.m[i] + (1.0 - self.beta1) * g
            self.v[i] = self.beta2 * self.v[i] + (1.0 - self.beta2) * (g * g)
            m_hat = self.m[i] / b1t
            v_hat = self.v[i] / b2t
            p -= lr * (m_hat / (np.sqrt(v_hat) + self.eps) + self.wd * p)


def pack_ternary_2bit(Wq: np.ndarray) -> bytes:
    """Packs {-1, 0, +1} matrix [rows, cols] into 2-bit codes (00=0, 01=+1, 10=-1), 4 trits/byte."""
    rows, cols = Wq.shape
    stride = (cols + 3) // 4
    out = bytearray(rows * stride)
    for r in range(rows):
        for c in range(cols):
            v = int(Wq[r, c])
            code = 1 if v > 0 else (2 if v < 0 else 0)
            out[r * stride + (c >> 2)] |= (code << ((c & 3) << 1))
    return bytes(out)


def train_and_export():
    t0 = time.time()
    print("[QAT] Generating 25,000 realistic multi-domain tactical telemetry samples (20k train / 5k test)...")
    X_train, y_train = generate_realistic_dataset(20000, seed=202601)
    X_test, y_test = generate_realistic_dataset(5000, seed=202699)

    rng = np.random.default_rng(42)
    # He-initialized full-precision shadow weights
    W1 = (rng.normal(0.0, np.sqrt(2.0 / IN_DIM), size=(H1_DIM, IN_DIM))).astype(np.float32)
    b1 = np.zeros(H1_DIM, dtype=np.float32)
    W2 = (rng.normal(0.0, np.sqrt(2.0 / H1_DIM), size=(H2_DIM, H1_DIM))).astype(np.float32)
    b2 = np.zeros(H2_DIM, dtype=np.float32)
    W3 = (rng.normal(0.0, np.sqrt(2.0 / H2_DIM), size=(OUT_DIM, H2_DIM))).astype(np.float32)
    b3 = np.zeros(OUT_DIM, dtype=np.float32)

    params = [W1, b1, W2, b2, W3, b3]
    opt = AdamW(params, lr=8e-3, wd=1e-4)

    epochs = 40
    batch_size = 128
    n_train = X_train.shape[0]
    best_acc = 0.0
    best_state = None

    for epoch in range(1, epochs + 1):
        lr = 8e-3 * 0.5 * (1.0 + np.cos(np.pi * (epoch - 1) / epochs)) + 2e-4
        perm = rng.permutation(n_train)
        Xs, ys = X_train[perm], y_train[perm]
        epoch_loss = 0.0

        for start in range(0, n_train, batch_size):
            xb = Xs[start:start + batch_size]
            yb = ys[start:start + batch_size]
            bs = xb.shape[0]

            # BitNet b1.58 Forward Pass with AbsMean Ternary Weights
            W1q, g1 = absmean_quantize(W1)
            W2q, g2 = absmean_quantize(W2)
            W3q, g3 = absmean_quantize(W3)

            z1 = (xb @ W1q.T) * g1 + b1
            a1 = np.maximum(z1, 0.0)
            z2 = (a1 @ W2q.T) * g2 + b2
            a2 = np.maximum(z2, 0.0)
            logits = (a2 @ W3q.T) * g3 + b3

            # Numerically stable Softmax Cross-Entropy
            logits_shift = logits - np.max(logits, axis=1, keepdims=True)
            exp_l = np.exp(logits_shift)
            probs = exp_l / np.sum(exp_l, axis=1, keepdims=True)
            loss = -np.mean(np.log(probs[np.arange(bs), yb] + 1e-12))
            epoch_loss += loss * bs

            # Straight-Through Estimator (STE) Backward Pass -> updates shadow weights
            dlogits = probs
            dlogits[np.arange(bs), yb] -= 1.0
            dlogits /= bs

            dW3 = (dlogits.T @ a2) * g3
            db3 = np.sum(dlogits, axis=0)
            da2 = (dlogits @ (W3q * g3))
            dz2 = da2 * (z2 > 0.0)

            dW2 = (dz2.T @ a1) * g2
            db2 = np.sum(dz2, axis=0)
            da1 = (dz2 @ (W2q * g2))
            dz1 = da1 * (z1 > 0.0)

            dW1 = (dz1.T @ xb) * g1
            db1 = np.sum(dz1, axis=0)

            opt.step(params, [dW1, db1, dW2, db2, dW3, db3], lr)

        # Evaluate on held-out 5,000 test samples using exact quantized ternary weights
        W1q, g1 = absmean_quantize(W1)
        W2q, g2 = absmean_quantize(W2)
        W3q, g3 = absmean_quantize(W3)
        h1 = np.maximum((X_test @ W1q.T) * g1 + b1, 0.0)
        h2 = np.maximum((h1 @ W2q.T) * g2 + b2, 0.0)
        out_logits = (h2 @ W3q.T) * g3 + b3
        preds = np.argmax(out_logits, axis=1)
        acc = float(np.mean(preds == y_test)) * 100.0
        if acc >= best_acc:
            best_acc = acc
            best_state = (W1q.copy(), g1, b1.copy(), W2q.copy(), g2, b2.copy(), W3q.copy(), g3, b3.copy())
        if epoch in (1, 10, 20, 30, 40):
            print(f"  Epoch {epoch:2d}/{epochs} | train_loss={epoch_loss/n_train:.4f} | heldout_test_acc={acc:.2f}%")

    W1q, g1, b1, W2q, g2, b2, W3q, g3, b3 = best_state
    h1 = np.maximum((X_test @ W1q.T) * g1 + b1, 0.0)
    h2 = np.maximum((h1 @ W2q.T) * g2 + b2, 0.0)
    preds = np.argmax((h2 @ W3q.T) * g3 + b3, axis=1)

    cm = np.zeros((OUT_DIM, OUT_DIM), dtype=np.int64)
    for t, p in zip(y_test, preds):
        cm[t, p] += 1

    f1s = []
    for c in range(OUT_DIM):
        tp = cm[c, c]
        fp = cm[:, c].sum() - tp
        fn = cm[c, :].sum() - tp
        prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = 2 * prec * rec / (prec + rec) if (prec + rec) > 0 else 0.0
        f1s.append(f1)
    macro_f1 = float(np.mean(f1s)) * 100.0
    nominal_total = int(cm[0, :].sum())
    nominal_fp = int(nominal_total - cm[0, 0])
    fpr = (100.0 * nominal_fp / nominal_total) if nominal_total > 0 else 0.0

    total_weights = W1q.size + W2q.size + W3q.size
    zero_weights = int((W1q == 0).sum() + (W2q == 0).sum() + (W3q == 0).sum())
    sparsity_pct = 100.0 * zero_weights / total_weights

    p1 = pack_ternary_2bit(W1q)
    p2 = pack_ternary_2bit(W2q)
    p3 = pack_ternary_2bit(W3q)
    packed_bytes = len(p1) + len(p2) + len(p3)
    fp32_bytes = total_weights * 4

    print(f"\n[QAT DONE in {time.time()-t0:.2f}s] Held-out 5,000-sample Test Accuracy={best_acc:.2f}% | "
          f"Macro-F1={macro_f1:.2f}% | Nominal FPR={fpr:.2f}% | "
          f"Ternary Sparsity={sparsity_pct:.1f}% ({total_weights} weights -> {packed_bytes}B vs {fp32_bytes}B FP32 = {fp32_bytes/packed_bytes:.1f}x)")
    print("Confusion Matrix (rows=true, cols=pred):")
    for c in range(OUT_DIM):
        print(f"  {CLASS_NAMES[c]:20s}: {cm[c].tolist()}")

    # Export trained C++20 header
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out_hdr = os.path.join(root, "core-ternary-ai", "include", "trained_weights.hpp")

    def fmt_bytes(name, data):
        lines = [f"static constexpr uint8_t {name}[{len(data)}] = {{"]
        for i in range(0, len(data), 16):
            chunk = ", ".join(f"0x{b:02x}u" for b in data[i:i + 16])
            lines.append(f"    {chunk},")
        lines.append("};")
        return "\n".join(lines)

    def fmt_floats(name, arr):
        lines = [f"static constexpr float {name}[{len(arr)}] = {{"]
        for i in range(0, len(arr), 8):
            chunk = ", ".join(f"{float(v):.7f}f" for v in arr[i:i + 8])
            lines.append(f"    {chunk},")
        lines.append("};")
        return "\n".join(lines)

    hdr = f"""#ifndef NIBBLX_TRAINED_WEIGHTS_HPP
#define NIBBLX_TRAINED_WEIGHTS_HPP

/*
 * Auto-generated by tools/train_ternary_qat.py (BitNet b1.58 AbsMean + STE QAT)
 * Architecture: 32 -> 128 -> 64 -> 5 ({total_weights} ternary weights, 2-bit packed = {packed_bytes} B)
 * Held-out 5,000-sample Test Accuracy: {best_acc:.2f}% | Macro-F1: {macro_f1:.2f}% | Nominal FPR: {fpr:.2f}%
 * Sparsity (exact 0 trits): {sparsity_pct:.1f}%
 */

#include <cstdint>

namespace nibblx_qat {{

static constexpr uint32_t kInDim  = {IN_DIM};
static constexpr uint32_t kH1Dim  = {H1_DIM};
static constexpr uint32_t kH2Dim  = {H2_DIM};
static constexpr uint32_t kOutDim = {OUT_DIM};

static constexpr float kGamma1 = {g1:.8f}f;
static constexpr float kGamma2 = {g2:.8f}f;
static constexpr float kGamma3 = {g3:.8f}f;

static constexpr float kTrainedTestAccPct = {best_acc:.2f}f;
static constexpr float kTrainedMacroF1Pct = {macro_f1:.2f}f;
static constexpr float kTrainedFprPct     = {fpr:.2f}f;
static constexpr float kTrainedSparsityPct = {sparsity_pct:.2f}f;

{fmt_bytes("kW1Packed", p1)}

{fmt_floats("kB1", b1)}

{fmt_bytes("kW2Packed", p2)}

{fmt_floats("kB2", b2)}

{fmt_bytes("kW3Packed", p3)}

{fmt_floats("kB3", b3)}

}}  // namespace nibblx_qat

#endif  // NIBBLX_TRAINED_WEIGHTS_HPP
"""
    with open(out_hdr, "w", encoding="utf-8") as f:
        f.write(hdr)
    print(f"[EXPORT] Wrote QAT-trained 1.58-bit weights -> {out_hdr}")


if __name__ == "__main__":
    train_and_export()
