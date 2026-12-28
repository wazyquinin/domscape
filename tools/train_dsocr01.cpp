// Standalone C++23 CTC Trainer for DOMScape DSOCR01\0 int8 CRNN+CTC models.
// Trains Conv1 -> 2x2 MaxPool -> [optional Conv2] -> Vertical Band Pool -> BiGRU -> Linear -> CTC
// using exact log-space forward-backward CTC loss, AdamW, multi-threaded mini-batches, and int8 export.
//
// Build: g++ -std=c++23 -O3 -march=native -pthread -Wall -Wextra tools/train_dsocr01.cpp -o build/train_dsocr01

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <random>
#include <string>
#include <thread>
#include <vector>

namespace {

inline float sigmoid_f(float x) noexcept {
  x = std::clamp(x, -20.0f, 20.0f);
  return 1.0f / (1.0f + std::exp(-x));
}

inline double log_add(double a, double b) noexcept {
  constexpr double kNegInf = -1e30;
  if (a <= kNegInf * 0.5) return b;
  if (b <= kNegInf * 0.5) return a;
  if (a < b) std::swap(a, b);
  return a + std::log1p(std::exp(b - a));
}

struct Sample {
  int w = 0;
  int h = 0;
  std::vector<float> img;       // [h * w], ink = 1.0, bg = 0.0
  std::vector<int> target;      // label indices in 1..V-1
  std::string text;
};

struct Dataset {
  int input_h = 24;
  std::vector<uint8_t> vocab;   // vocab[0] == 0 (CTC blank)
  std::vector<Sample> samples;
};

static bool load_dataset(const std::string& path, Dataset& ds) {
  std::ifstream f(path, std::ios::binary);
  if (!f.is_open()) {
    std::cerr << "Failed to open dataset: " << path << "\n";
    return false;
  }
  char magic[8];
  if (!f.read(magic, 8) || std::memcmp(magic, "DSDATA1\0", 8) != 0) {
    std::cerr << "Bad dataset magic in " << path << "\n";
    return false;
  }
  uint32_t ih = 0, vsz = 0, n = 0;
  f.read(reinterpret_cast<char*>(&ih), 4);
  f.read(reinterpret_cast<char*>(&vsz), 4);
  f.read(reinterpret_cast<char*>(&n), 4);
  ds.input_h = static_cast<int>(ih);
  ds.vocab.resize(vsz);
  f.read(reinterpret_cast<char*>(ds.vocab.data()), vsz);
  ds.samples.resize(n);
  int char_map[256];
  std::fill(char_map, char_map + 256, -1);
  for (uint32_t i = 1; i < vsz; ++i) char_map[ds.vocab[i]] = static_cast<int>(i);
  std::vector<uint8_t> buf;
  for (uint32_t i = 0; i < n; ++i) {
    uint16_t w = 0, h = 0, tlen = 0;
    f.read(reinterpret_cast<char*>(&w), 2);
    f.read(reinterpret_cast<char*>(&h), 2);
    f.read(reinterpret_cast<char*>(&tlen), 2);
    std::string txt(tlen, '\0');
    if (tlen > 0) f.read(txt.data(), tlen);
    size_t npix = static_cast<size_t>(w) * h;
    buf.resize(npix);
    f.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(npix));
    if (!f) {
      std::cerr << "Truncated dataset at sample " << i << "\n";
      return false;
    }
    Sample& s = ds.samples[i];
    s.w = w;
    s.h = h;
    s.text = std::move(txt);
    s.img.resize(npix);
    for (size_t k = 0; k < npix; ++k) s.img[k] = static_cast<float>(buf[k]) / 255.0f;
    s.target.reserve(s.text.size());
    for (unsigned char ch : s.text) {
      int ci = char_map[ch];
      if (ci > 0) s.target.push_back(ci);
    }
  }
  return true;
}

struct Params {
  int ih = 24;
  int C = 16;
  int K = 3;
  int pool_h = 6;
  int H = 96;
  int V = 84;  // default DSOCR01 v8 vocab (blank + space + alnum + .,'- + :;$%/+=()!?#@&"*)
  bool bidir = true;
  bool maxpool2 = true;
  bool use_conv2 = true;
  std::vector<uint8_t> vocab;

  int F() const noexcept { return C * pool_h; }
  int dirs() const noexcept { return bidir ? 2 : 1; }
  int P() const noexcept { return H * dirs(); }

  std::vector<float> conv_w;     // [C * K * K]
  std::vector<float> conv_b;     // [C]
  std::vector<float> conv2_w;    // [C * C * K * K]
  std::vector<float> conv2_b;    // [C]
  std::vector<float> w_ih[2];    // [3H * F]
  std::vector<float> w_hh[2];    // [3H * H]
  std::vector<float> b_ih[2];    // [3H]
  std::vector<float> b_hh[2];    // [3H]
  std::vector<float> fc_w;       // [V * P]
  std::vector<float> fc_b;       // [V]

  void alloc_zeros() {
    conv_w.assign(static_cast<size_t>(C) * K * K, 0.0f);
    conv_b.assign(C, 0.0f);
    if (use_conv2) {
      conv2_w.assign(static_cast<size_t>(C) * C * K * K, 0.0f);
      conv2_b.assign(C, 0.0f);
    } else {
      conv2_w.clear();
      conv2_b.clear();
    }
    for (int d = 0; d < dirs(); ++d) {
      w_ih[d].assign(static_cast<size_t>(3 * H) * F(), 0.0f);
      w_hh[d].assign(static_cast<size_t>(3 * H) * H, 0.0f);
      b_ih[d].assign(3 * H, 0.0f);
      b_hh[d].assign(3 * H, 0.0f);
    }
    fc_w.assign(static_cast<size_t>(V) * P(), 0.0f);
    fc_b.assign(V, 0.0f);
  }

  void init_random(uint64_t seed) {
    alloc_zeros();
    std::mt19937 rng(seed);
    auto fill_he = [&](std::vector<float>& v, float fan_in) {
      float sd = std::sqrt(2.0f / std::max(1.0f, fan_in));
      std::normal_distribution<float> dist(0.0f, sd);
      for (float& x : v) x = dist(rng);
    };
    auto fill_xavier = [&](std::vector<float>& v, float fan_in, float fan_out) {
      float lim = std::sqrt(6.0f / std::max(1.0f, fan_in + fan_out));
      std::uniform_real_distribution<float> dist(-lim, lim);
      for (float& x : v) x = dist(rng);
    };
    fill_he(conv_w, static_cast<float>(K * K));
    if (use_conv2) fill_he(conv2_w, static_cast<float>(C * K * K));
    for (int d = 0; d < dirs(); ++d) {
      fill_xavier(w_ih[d], static_cast<float>(F()), static_cast<float>(H));
      fill_xavier(w_hh[d], static_cast<float>(H), static_cast<float>(H));
      // Slight negative update-gate bias encourages responsiveness early in CTC.
      for (int i = 0; i < H; ++i) b_ih[d][H + i] = -0.5f;
    }
    fill_xavier(fc_w, static_cast<float>(P()), static_cast<float>(V));
    fc_b[0] = 0.5f;  // mild blank prior stabilizes early CTC alignment
  }

  void add_scaled(const Params& g, float s) {
    auto acc = [&](std::vector<float>& a, const std::vector<float>& b) {
      for (size_t i = 0; i < a.size(); ++i) a[i] += b[i] * s;
    };
    acc(conv_w, g.conv_w); acc(conv_b, g.conv_b);
    if (use_conv2) { acc(conv2_w, g.conv2_w); acc(conv2_b, g.conv2_b); }
    for (int d = 0; d < dirs(); ++d) {
      acc(w_ih[d], g.w_ih[d]); acc(w_hh[d], g.w_hh[d]);
      acc(b_ih[d], g.b_ih[d]); acc(b_hh[d], g.b_hh[d]);
    }
    acc(fc_w, g.fc_w); acc(fc_b, g.fc_b);
  }

  void zero() {
    auto z = [](std::vector<float>& v) { std::fill(v.begin(), v.end(), 0.0f); };
    z(conv_w); z(conv_b);
    z(conv2_w); z(conv2_b);
    for (int d = 0; d < dirs(); ++d) {
      z(w_ih[d]); z(w_hh[d]); z(b_ih[d]); z(b_hh[d]);
    }
    z(fc_w); z(fc_b);
  }

  float grad_norm() const {
    double sq = 0.0;
    auto acc = [&](const std::vector<float>& v) { for (float x : v) sq += double(x) * x; };
    acc(conv_w); acc(conv_b);
    if (use_conv2) { acc(conv2_w); acc(conv2_b); }
    for (int d = 0; d < dirs(); ++d) {
      acc(w_ih[d]); acc(w_hh[d]); acc(b_ih[d]); acc(b_hh[d]);
    }
    acc(fc_w); acc(fc_b);
    return static_cast<float>(std::sqrt(sq));
  }

  void scale_all(float s) {
    auto sc = [&](std::vector<float>& v) { for (float& x : v) x *= s; };
    sc(conv_w); sc(conv_b);
    if (use_conv2) { sc(conv2_w); sc(conv2_b); }
    for (int d = 0; d < dirs(); ++d) {
      sc(w_ih[d]); sc(w_hh[d]); sc(b_ih[d]); sc(b_hh[d]);
    }
    sc(fc_w); sc(fc_b);
  }
};

struct AdamWState {
  Params m, v;
  int step = 0;
  void init(const Params& p) {
    m = p; m.zero();
    v = p; v.zero();
    step = 0;
  }
  void update(Params& p, const Params& g, float lr, float wd, float clip_norm = 5.0f) {
    ++step;
    constexpr float b1 = 0.9f, b2 = 0.999f, eps = 1e-8f;
    float gn = g.grad_norm();
    float gs = (gn > clip_norm && gn > 0.0f) ? (clip_norm / gn) : 1.0f;
    float bc1 = 1.0f - std::pow(b1, static_cast<float>(step));
    float bc2 = 1.0f - std::pow(b2, static_cast<float>(step));
    auto upd = [&](std::vector<float>& pw, const std::vector<float>& gw,
                   std::vector<float>& mw, std::vector<float>& vw, bool decay) {
      for (size_t i = 0; i < pw.size(); ++i) {
        float gi = gw[i] * gs;
        mw[i] = b1 * mw[i] + (1.0f - b1) * gi;
        vw[i] = b2 * vw[i] + (1.0f - b2) * gi * gi;
        float mh = mw[i] / bc1;
        float vh = vw[i] / bc2;
        if (decay && wd > 0.0f) pw[i] *= (1.0f - lr * wd);
        pw[i] -= lr * mh / (std::sqrt(vh) + eps);
      }
    };
    upd(p.conv_w, g.conv_w, m.conv_w, v.conv_w, true);
    upd(p.conv_b, g.conv_b, m.conv_b, v.conv_b, false);
    if (p.use_conv2) {
      upd(p.conv2_w, g.conv2_w, m.conv2_w, v.conv2_w, true);
      upd(p.conv2_b, g.conv2_b, m.conv2_b, v.conv2_b, false);
    }
    for (int d = 0; d < p.dirs(); ++d) {
      upd(p.w_ih[d], g.w_ih[d], m.w_ih[d], v.w_ih[d], true);
      upd(p.w_hh[d], g.w_hh[d], m.w_hh[d], v.w_hh[d], true);
      upd(p.b_ih[d], g.b_ih[d], m.b_ih[d], v.b_ih[d], false);
      upd(p.b_hh[d], g.b_hh[d], m.b_hh[d], v.b_hh[d], false);
    }
    upd(p.fc_w, g.fc_w, m.fc_w, v.fc_w, true);
    upd(p.fc_b, g.fc_b, m.fc_b, v.fc_b, false);
  }
};

struct ForwardCache {
  int iw = 0, ih = 0, ph = 0, pw = 0, T = 0;
  std::vector<float> conv1_out;    // [C * ih * iw]
  std::vector<float> pooled;       // [C * ph * pw]
  std::vector<int> pool_idx;       // [C * ph * pw] linear idx in [ih * iw]
  std::vector<float> conv2_out;    // [C * ph * pw]
  std::vector<float> seq;          // [T * F]
  std::vector<float> h_all;        // [T * P]
  std::vector<float> r_gate[2];    // [T * H]
  std::vector<float> z_gate[2];    // [T * H]
  std::vector<float> n_gate[2];    // [T * H]
  std::vector<float> g_hh_all[2];  // [T * 3H]
  std::vector<float> logits;       // [T * V]
  std::vector<float> log_probs;    // [T * V]
};

static std::string ctc_greedy_decode(const Params& p, const std::vector<float>& logits, int T) {
  std::string out;
  int prev = 0;
  for (int t = 0; t < T; ++t) {
    const float* lt = logits.data() + static_cast<size_t>(t) * p.V;
    int best = 0;
    float bv = lt[0];
    for (int v = 1; v < p.V; ++v) {
      if (lt[v] > bv) { bv = lt[v]; best = v; }
    }
    if (best != 0 && best != prev) {
      uint8_t ch = p.vocab[best];
      if (ch >= 0x20 && ch < 0x7F) out.push_back(static_cast<char>(ch));
    }
    prev = best;
  }
  return out;
}

static void forward_sample(const Params& p, const Sample& s, ForwardCache& fc, bool need_grads) {
  const int ih = p.ih, iw = s.w, C = p.C, K = p.K, pad = K / 2;
  fc.ih = ih; fc.iw = iw;
  fc.conv1_out.assign(static_cast<size_t>(C) * ih * iw, 0.0f);
  for (int c = 0; c < C; ++c) {
    const float* kw = p.conv_w.data() + static_cast<size_t>(c) * K * K;
    const float b = p.conv_b[c];
    float* dst = fc.conv1_out.data() + static_cast<size_t>(c) * ih * iw;
    for (int y = 0; y < ih; ++y) {
      for (int x = 0; x < iw; ++x) {
        float acc = b;
        for (int ky = 0; ky < K; ++ky) {
          int iy = y + ky - pad;
          if (iy < 0 || iy >= ih) continue;
          const float* srow = s.img.data() + static_cast<size_t>(iy) * iw;
          for (int kx = 0; kx < K; ++kx) {
            int ix = x + kx - pad;
            if (ix < 0 || ix >= iw) continue;
            acc += srow[ix] * kw[ky * K + kx];
          }
        }
        dst[static_cast<size_t>(y) * iw + x] = acc > 0.0f ? acc : 0.0f;
      }
    }
  }

  const float* feat_ptr = fc.conv1_out.data();
  int ph = ih, pw = iw;
  if (p.maxpool2 && ih >= 2 && iw >= 2) {
    ph = ih / 2;
    pw = iw / 2;
    fc.pooled.assign(static_cast<size_t>(C) * ph * pw, 0.0f);
    if (need_grads) fc.pool_idx.assign(static_cast<size_t>(C) * ph * pw, 0);
    for (int c = 0; c < C; ++c) {
      const float* src = fc.conv1_out.data() + static_cast<size_t>(c) * ih * iw;
      float* dst = fc.pooled.data() + static_cast<size_t>(c) * ph * pw;
      int* pi = need_grads ? (fc.pool_idx.data() + static_cast<size_t>(c) * ph * pw) : nullptr;
      for (int y = 0; y < ph; ++y) {
        for (int x = 0; x < pw; ++x) {
          int i0 = (y * 2) * iw + (x * 2);
          int i1 = i0 + 1;
          int i2 = i0 + iw;
          int i3 = i2 + 1;
          float mx = src[i0]; int bi = i0;
          if (src[i1] > mx) { mx = src[i1]; bi = i1; }
          if (src[i2] > mx) { mx = src[i2]; bi = i2; }
          if (src[i3] > mx) { mx = src[i3]; bi = i3; }
          dst[static_cast<size_t>(y) * pw + x] = mx;
          if (pi) pi[static_cast<size_t>(y) * pw + x] = bi;
        }
      }
    }
    feat_ptr = fc.pooled.data();
  }
  fc.ph = ph; fc.pw = pw;

  if (p.use_conv2) {
    fc.conv2_out.assign(static_cast<size_t>(C) * ph * pw, 0.0f);
    const int k2 = K * K;
    for (int oc = 0; oc < C; ++oc) {
      const float* kw_base = p.conv2_w.data() + static_cast<size_t>(oc) * C * k2;
      const float b = p.conv2_b[oc];
      float* dst = fc.conv2_out.data() + static_cast<size_t>(oc) * ph * pw;
      for (int y = 0; y < ph; ++y) {
        for (int x = 0; x < pw; ++x) {
          float acc = b;
          for (int ic = 0; ic < C; ++ic) {
            const float* sic = feat_ptr + static_cast<size_t>(ic) * ph * pw;
            const float* kw = kw_base + static_cast<size_t>(ic) * k2;
            for (int ky = 0; ky < K; ++ky) {
              int iy = y + ky - pad;
              if (iy < 0 || iy >= ph) continue;
              const float* srow = sic + static_cast<size_t>(iy) * pw;
              for (int kx = 0; kx < K; ++kx) {
                int ix = x + kx - pad;
                if (ix < 0 || ix >= pw) continue;
                acc += srow[ix] * kw[ky * K + kx];
              }
            }
          }
          dst[static_cast<size_t>(y) * pw + x] = acc > 0.0f ? acc : 0.0f;
        }
      }
    }
    feat_ptr = fc.conv2_out.data();
  }

  const int T = pw, PB = p.pool_h, F = p.F();
  fc.T = T;
  fc.seq.assign(static_cast<size_t>(T) * F, 0.0f);
  for (int t = 0; t < T; ++t) {
    float* ft = fc.seq.data() + static_cast<size_t>(t) * F;
    for (int b = 0; b < PB; ++b) {
      int ry0 = (b * ph) / PB;
      int ry1 = std::min(ph, std::max(ry0 + 1, ((b + 1) * ph) / PB));
      if (ry0 >= ph) continue;
      float inv = 1.0f / static_cast<float>(ry1 - ry0);
      for (int c = 0; c < C; ++c) {
        const float* chp = feat_ptr + static_cast<size_t>(c) * ph * pw;
        float sum = 0.0f;
        for (int y = ry0; y < ry1; ++y) sum += chp[static_cast<size_t>(y) * pw + t];
        ft[b * C + c] = sum * inv;
      }
    }
  }

  const int H = p.H, dirs = p.dirs(), P = p.P();
  fc.h_all.assign(static_cast<size_t>(T) * P, 0.0f);
  std::vector<float> h_prev(H, 0.0f), g_ih(3 * H, 0.0f), g_hh(3 * H, 0.0f);
  for (int d = 0; d < dirs; ++d) {
    if (need_grads) {
      fc.r_gate[d].assign(static_cast<size_t>(T) * H, 0.0f);
      fc.z_gate[d].assign(static_cast<size_t>(T) * H, 0.0f);
      fc.n_gate[d].assign(static_cast<size_t>(T) * H, 0.0f);
      fc.g_hh_all[d].assign(static_cast<size_t>(T) * 3 * H, 0.0f);
    }
    std::fill(h_prev.begin(), h_prev.end(), 0.0f);
    const auto& wi_all = p.w_ih[d];
    const auto& wh_all = p.w_hh[d];
    const auto& bi = p.b_ih[d];
    const auto& bh = p.b_hh[d];
    for (int step = 0; step < T; ++step) {
      int t = (d == 0) ? step : (T - 1 - step);
      const float* xt = fc.seq.data() + static_cast<size_t>(t) * F;
      for (int g = 0; g < 3 * H; ++g) {
        const float* wi = wi_all.data() + static_cast<size_t>(g) * F;
        float ai = bi[g];
        for (int j = 0; j < F; ++j) ai += wi[j] * xt[j];
        g_ih[g] = ai;
        const float* wh = wh_all.data() + static_cast<size_t>(g) * H;
        float ah = bh[g];
        for (int j = 0; j < H; ++j) ah += wh[j] * h_prev[j];
        g_hh[g] = ah;
      }
      float* hout = fc.h_all.data() + static_cast<size_t>(t) * P + d * H;
      if (need_grads) {
        std::memcpy(fc.g_hh_all[d].data() + static_cast<size_t>(t) * 3 * H, g_hh.data(), 3 * H * sizeof(float));
      }
      for (int i = 0; i < H; ++i) {
        float r = sigmoid_f(g_ih[i] + g_hh[i]);
        float z = sigmoid_f(g_ih[H + i] + g_hh[H + i]);
        float n = std::tanh(g_ih[2 * H + i] + r * g_hh[2 * H + i]);
        float hv = (1.0f - z) * n + z * h_prev[i];
        hout[i] = hv;
        h_prev[i] = hv;
        if (need_grads) {
          fc.r_gate[d][static_cast<size_t>(t) * H + i] = r;
          fc.z_gate[d][static_cast<size_t>(t) * H + i] = z;
          fc.n_gate[d][static_cast<size_t>(t) * H + i] = n;
        }
      }
    }
  }

  const int V = p.V;
  fc.logits.assign(static_cast<size_t>(T) * V, 0.0f);
  fc.log_probs.assign(static_cast<size_t>(T) * V, 0.0f);
  for (int t = 0; t < T; ++t) {
    const float* ht = fc.h_all.data() + static_cast<size_t>(t) * P;
    float* lt = fc.logits.data() + static_cast<size_t>(t) * V;
    float mx = -1e30f;
    for (int v = 0; v < V; ++v) {
      const float* fw = p.fc_w.data() + static_cast<size_t>(v) * P;
      float acc = p.fc_b[v];
      for (int j = 0; j < P; ++j) acc += fw[j] * ht[j];
      lt[v] = acc;
      if (acc > mx) mx = acc;
    }
    double denom = 0.0;
    for (int v = 0; v < V; ++v) denom += std::exp(static_cast<double>(lt[v] - mx));
    float lse = mx + static_cast<float>(std::log(denom));
    float* lp = fc.log_probs.data() + static_cast<size_t>(t) * V;
    for (int v = 0; v < V; ++v) lp[v] = lt[v] - lse;
  }
}

// Computes exact CTC negative log-likelihood and gradient w.r.t. logits.
static double ctc_loss_and_grad(const ForwardCache& fc, const std::vector<int>& target,
                                int V, std::vector<float>& dlogits) {
  const int T = fc.T;
  const int L = static_cast<int>(target.size());
  const int S = 2 * L + 1;
  dlogits.assign(static_cast<size_t>(T) * V, 0.0f);
  if (L == 0 || T < L) return 0.0;
  // Minimum frames needed including mandatory blanks between identical consecutive chars
  int min_t = L;
  for (int i = 1; i < L; ++i) {
    if (target[i] == target[i - 1]) ++min_t;
  }
  if (T < min_t) return 0.0;

  std::vector<int> ext(S, 0);
  for (int i = 0; i < L; ++i) ext[2 * i + 1] = target[i];

  constexpr double kNegInf = -1e30;
  std::vector<double> alpha(static_cast<size_t>(T) * S, kNegInf);
  std::vector<double> beta(static_cast<size_t>(T) * S, kNegInf);

  alpha[0] = fc.log_probs[ext[0]];
  if (S > 1) alpha[1] = fc.log_probs[ext[1]];
  for (int t = 1; t < T; ++t) {
    const float* lp = fc.log_probs.data() + static_cast<size_t>(t) * V;
    double* cur = alpha.data() + static_cast<size_t>(t) * S;
    const double* prv = alpha.data() + static_cast<size_t>(t - 1) * S;
    for (int s = 0; s < S; ++s) {
      double acc = prv[s];
      if (s > 0) acc = log_add(acc, prv[s - 1]);
      if (s > 1 && ext[s] != 0 && ext[s] != ext[s - 2]) acc = log_add(acc, prv[s - 2]);
      cur[s] = acc + lp[ext[s]];
    }
  }
  double log_z = alpha[static_cast<size_t>(T - 1) * S + (S - 1)];
  if (S > 1) log_z = log_add(log_z, alpha[static_cast<size_t>(T - 1) * S + (S - 2)]);
  if (!std::isfinite(log_z) || log_z <= kNegInf * 0.25) return 0.0;

  beta[static_cast<size_t>(T - 1) * S + (S - 1)] = 0.0;
  if (S > 1) beta[static_cast<size_t>(T - 1) * S + (S - 2)] = 0.0;
  for (int t = T - 2; t >= 0; --t) {
    const float* lpn = fc.log_probs.data() + static_cast<size_t>(t + 1) * V;
    double* cur = beta.data() + static_cast<size_t>(t) * S;
    const double* nxt = beta.data() + static_cast<size_t>(t + 1) * S;
    for (int s = 0; s < S; ++s) {
      double acc = nxt[s] + lpn[ext[s]];
      if (s + 1 < S) acc = log_add(acc, nxt[s + 1] + lpn[ext[s + 1]]);
      if (s + 2 < S && ext[s + 2] != 0 && ext[s + 2] != ext[s]) {
        acc = log_add(acc, nxt[s + 2] + lpn[ext[s + 2]]);
      }
      cur[s] = acc;
    }
  }

  // Exact gradient: d(-log_z)/d_logit[t, c] = p[t, c] - sum_{s: ext[s]==c} exp(alpha[t,s]+beta[t,s]-log_z)
  for (int t = 0; t < T; ++t) {
    const float* lp = fc.log_probs.data() + static_cast<size_t>(t) * V;
    float* dl = dlogits.data() + static_cast<size_t>(t) * V;
    for (int v = 0; v < V; ++v) dl[v] = std::exp(lp[v]);
    const double* at = alpha.data() + static_cast<size_t>(t) * S;
    const double* bt = beta.data() + static_cast<size_t>(t) * S;
    for (int s = 0; s < S; ++s) {
      double g = std::exp(at[s] + bt[s] - log_z);
      if (std::isfinite(g)) dl[ext[s]] -= static_cast<float>(g);
    }
  }
  return -log_z / static_cast<double>(std::max(1, L));
}

static void backward_sample(const Params& p, const Sample& s, const ForwardCache& fc,
                            const std::vector<float>& dlogits, Params& g) {
  const int T = fc.T, C = p.C, K = p.K, pad = K / 2, H = p.H, dirs = p.dirs(), P = p.P(), V = p.V, F = p.F();
  const int ph = fc.ph, pw = fc.pw, ih = fc.ih, iw = fc.iw;
  // Normalize gradient per target char length to match loss = -log_z / L
  const float inv_L = 1.0f / static_cast<float>(std::max<size_t>(1, s.target.size()));

  // 1) FC backward
  std::vector<float> dh_all(static_cast<size_t>(T) * P, 0.0f);
  for (int t = 0; t < T; ++t) {
    const float* dl = dlogits.data() + static_cast<size_t>(t) * V;
    const float* ht = fc.h_all.data() + static_cast<size_t>(t) * P;
    float* dht = dh_all.data() + static_cast<size_t>(t) * P;
    for (int v = 0; v < V; ++v) {
      float dv = dl[v] * inv_L;
      if (std::fabs(dv) < 1e-12f) continue;
      g.fc_b[v] += dv;
      float* gfw = g.fc_w.data() + static_cast<size_t>(v) * P;
      const float* pfw = p.fc_w.data() + static_cast<size_t>(v) * P;
      for (int j = 0; j < P; ++j) {
        gfw[j] += dv * ht[j];
        dht[j] += dv * pfw[j];
      }
    }
  }

  // 2) BiGRU backward
  std::vector<float> dseq(static_cast<size_t>(T) * F, 0.0f);
  std::vector<float> dh_next(H, 0.0f);
  std::vector<float> dg_ih(3 * H, 0.0f), dg_hh(3 * H, 0.0f);
  for (int d = 0; d < dirs; ++d) {
    std::fill(dh_next.begin(), dh_next.end(), 0.0f);
    for (int step = T - 1; step >= 0; --step) {
      int t = (d == 0) ? step : (T - 1 - step);
      int t_prev = (d == 0) ? (t - 1) : (t + 1);
      bool has_prev = (step > 0);
      const float* h_prev = has_prev ? (fc.h_all.data() + static_cast<size_t>(t_prev) * P + d * H) : nullptr;
      const float* dh_cur = dh_all.data() + static_cast<size_t>(t) * P + d * H;
      const float* rt = fc.r_gate[d].data() + static_cast<size_t>(t) * H;
      const float* zt = fc.z_gate[d].data() + static_cast<size_t>(t) * H;
      const float* nt = fc.n_gate[d].data() + static_cast<size_t>(t) * H;
      const float* ghh = fc.g_hh_all[d].data() + static_cast<size_t>(t) * 3 * H;
      for (int i = 0; i < H; ++i) {
        float dh = dh_cur[i] + dh_next[i];
        float r = rt[i], z = zt[i], n = nt[i];
        float hp = has_prev ? h_prev[i] : 0.0f;
        float dn = dh * (1.0f - z);
        float dz = dh * (hp - n);
        float dg_n = dn * (1.0f - n * n);
        float dr = dg_n * ghh[2 * H + i];
        float dg_r = dr * r * (1.0f - r);
        float dg_z = dz * z * (1.0f - z);
        dg_ih[i] = dg_r;
        dg_ih[H + i] = dg_z;
        dg_ih[2 * H + i] = dg_n;
        dg_hh[i] = dg_r;
        dg_hh[H + i] = dg_z;
        dg_hh[2 * H + i] = dg_n * r;
        dh_next[i] = dh * z;
      }
      const float* xt = fc.seq.data() + static_cast<size_t>(t) * F;
      float* dxt = dseq.data() + static_cast<size_t>(t) * F;
      for (int gi = 0; gi < 3 * H; ++gi) {
        float di = dg_ih[gi];
        float dhv = dg_hh[gi];
        g.b_ih[d][gi] += di;
        g.b_hh[d][gi] += dhv;
        float* gwi = g.w_ih[d].data() + static_cast<size_t>(gi) * F;
        const float* pwi = p.w_ih[d].data() + static_cast<size_t>(gi) * F;
        for (int j = 0; j < F; ++j) {
          gwi[j] += di * xt[j];
          dxt[j] += di * pwi[j];
        }
        float* gwh = g.w_hh[d].data() + static_cast<size_t>(gi) * H;
        const float* pwh = p.w_hh[d].data() + static_cast<size_t>(gi) * H;
        if (has_prev) {
          for (int j = 0; j < H; ++j) {
            gwh[j] += dhv * h_prev[j];
            dh_next[j] += dhv * pwh[j];
          }
        }
      }
    }
  }

  // 3) Adaptive vertical band pooling backward
  const int PB = p.pool_h;
  std::vector<float> dfeat(static_cast<size_t>(C) * ph * pw, 0.0f);
  for (int t = 0; t < T; ++t) {
    const float* dft = dseq.data() + static_cast<size_t>(t) * F;
    for (int b = 0; b < PB; ++b) {
      int ry0 = (b * ph) / PB;
      int ry1 = std::min(ph, std::max(ry0 + 1, ((b + 1) * ph) / PB));
      if (ry0 >= ph) continue;
      float inv = 1.0f / static_cast<float>(ry1 - ry0);
      for (int c = 0; c < C; ++c) {
        float gv = dft[b * C + c] * inv;
        float* dch = dfeat.data() + static_cast<size_t>(c) * ph * pw;
        for (int y = ry0; y < ry1; ++y) dch[static_cast<size_t>(y) * pw + t] += gv;
      }
    }
  }

  // 4) Optional Conv2 backward
  const float* dpool_src = dfeat.data();
  std::vector<float> dpooled;
  if (p.use_conv2) {
    const float* in_ptr = p.maxpool2 ? fc.pooled.data() : fc.conv1_out.data();
    dpooled.assign(static_cast<size_t>(C) * ph * pw, 0.0f);
    const int k2 = K * K;
    for (int oc = 0; oc < C; ++oc) {
      const float* out_oc = fc.conv2_out.data() + static_cast<size_t>(oc) * ph * pw;
      const float* dout_oc = dfeat.data() + static_cast<size_t>(oc) * ph * pw;
      const float* kw_base = p.conv2_w.data() + static_cast<size_t>(oc) * C * k2;
      float* gkw_base = g.conv2_w.data() + static_cast<size_t>(oc) * C * k2;
      float gb = 0.0f;
      for (int y = 0; y < ph; ++y) {
        for (int x = 0; x < pw; ++x) {
          size_t idx = static_cast<size_t>(y) * pw + x;
          if (out_oc[idx] <= 0.0f) continue;  // ReLU mask
          float dv = dout_oc[idx];
          if (dv == 0.0f) continue;
          gb += dv;
          for (int ic = 0; ic < C; ++ic) {
            const float* sic = in_ptr + static_cast<size_t>(ic) * ph * pw;
            float* dic = dpooled.data() + static_cast<size_t>(ic) * ph * pw;
            const float* kw = kw_base + static_cast<size_t>(ic) * k2;
            float* gkw = gkw_base + static_cast<size_t>(ic) * k2;
            for (int ky = 0; ky < K; ++ky) {
              int iy = y + ky - pad;
              if (iy < 0 || iy >= ph) continue;
              for (int kx = 0; kx < K; ++kx) {
                int ix = x + kx - pad;
                if (ix < 0 || ix >= pw) continue;
                size_t si = static_cast<size_t>(iy) * pw + ix;
                gkw[ky * K + kx] += dv * sic[si];
                dic[si] += dv * kw[ky * K + kx];
              }
            }
          }
        }
      }
      g.conv2_b[oc] += gb;
    }
    dpool_src = dpooled.data();
  }

  // 5) Optional 2x2 MaxPool backward
  std::vector<float> dconv1;
  const float* dc1_ptr = dpool_src;
  if (p.maxpool2 && ih >= 2 && iw >= 2) {
    dconv1.assign(static_cast<size_t>(C) * ih * iw, 0.0f);
    for (int c = 0; c < C; ++c) {
      const float* dp = dpool_src + static_cast<size_t>(c) * ph * pw;
      const int* pi = fc.pool_idx.data() + static_cast<size_t>(c) * ph * pw;
      float* dc = dconv1.data() + static_cast<size_t>(c) * ih * iw;
      for (int i = 0; i < ph * pw; ++i) dc[pi[i]] += dp[i];
    }
    dc1_ptr = dconv1.data();
  }

  // 6) Conv1 backward
  for (int c = 0; c < C; ++c) {
    const float* out_c = fc.conv1_out.data() + static_cast<size_t>(c) * ih * iw;
    const float* dc = dc1_ptr + static_cast<size_t>(c) * ih * iw;
    float* gkw = g.conv_w.data() + static_cast<size_t>(c) * K * K;
    float gb = 0.0f;
    for (int y = 0; y < ih; ++y) {
      for (int x = 0; x < iw; ++x) {
        size_t idx = static_cast<size_t>(y) * iw + x;
        if (out_c[idx] <= 0.0f) continue;
        float dv = dc[idx];
        if (dv == 0.0f) continue;
        gb += dv;
        for (int ky = 0; ky < K; ++ky) {
          int iy = y + ky - pad;
          if (iy < 0 || iy >= ih) continue;
          for (int kx = 0; kx < K; ++kx) {
            int ix = x + kx - pad;
            if (ix < 0 || ix >= iw) continue;
            gkw[ky * K + kx] += dv * s.img[static_cast<size_t>(iy) * iw + ix];
          }
        }
      }
    }
    g.conv_b[c] += gb;
  }
}

static size_t levenshtein(const std::string& a, const std::string& b) {
  std::vector<size_t> dp(b.size() + 1);
  for (size_t j = 0; j <= b.size(); ++j) dp[j] = j;
  for (size_t i = 0; i < a.size(); ++i) {
    size_t prev = dp[0];
    dp[0] = i + 1;
    for (size_t j = 0; j < b.size(); ++j) {
      size_t tmp = dp[j + 1];
      size_t cost = (a[i] == b[j]) ? 0 : 1;
      dp[j + 1] = std::min({dp[j + 1] + 1, dp[j] + 1, prev + cost});
      prev = tmp;
    }
  }
  return dp[b.size()];
}

static void quantize_tensor(const std::vector<float>& src, std::vector<int8_t>& dst, float& scale_out) {
  float mx = 0.0f;
  for (float v : src) mx = std::max(mx, std::fabs(v));
  scale_out = (mx > 0.0f) ? (mx / 127.0f) : 1.0f;
  dst.resize(src.size());
  for (size_t i = 0; i < src.size(); ++i) {
    float q = std::round(src[i] / scale_out);
    dst[i] = static_cast<int8_t>(std::clamp(q, -127.0f, 127.0f));
  }
}

static void quantize_group(const std::vector<std::vector<float>*>& srcs,
                           std::vector<std::vector<int8_t>*>& dsts, float& scale_out) {
  float mx = 0.0f;
  for (const auto* s : srcs) for (float v : *s) mx = std::max(mx, std::fabs(v));
  scale_out = (mx > 0.0f) ? (mx / 127.0f) : 1.0f;
  for (size_t k = 0; k < srcs.size(); ++k) {
    const auto& src = *srcs[k];
    auto& dst = *dsts[k];
    dst.resize(src.size());
    for (size_t i = 0; i < src.size(); ++i) {
      float q = std::round(src[i] / scale_out);
      dst[i] = static_cast<int8_t>(std::clamp(q, -127.0f, 127.0f));
    }
  }
}

static bool save_dsocr01(const Params& p, const std::string& path, size_t& bytes_out) {
  uint32_t flags = (p.bidir ? 1u : 0u) | (p.maxpool2 ? 2u : 0u) | (p.use_conv2 ? 4u : 0u);
  std::vector<int8_t> q_cv1, q_cv2, q_wih[2], q_whh[2], q_fc;
  float sc_in = 1.0f, sc_cv1 = 1.0f, sc_cv2 = 1.0f, sc_rnn = 1.0f, sc_fc = 1.0f;
  quantize_tensor(p.conv_w, q_cv1, sc_cv1);
  if (p.use_conv2) quantize_tensor(p.conv2_w, q_cv2, sc_cv2);
  {
    std::vector<std::vector<float>*> rs;
    std::vector<std::vector<int8_t>*> qrs;
    for (int d = 0; d < p.dirs(); ++d) {
      rs.push_back(const_cast<std::vector<float>*>(&p.w_ih[d])); qrs.push_back(&q_wih[d]);
      rs.push_back(const_cast<std::vector<float>*>(&p.w_hh[d])); qrs.push_back(&q_whh[d]);
    }
    quantize_group(rs, qrs, sc_rnn);
  }
  quantize_tensor(p.fc_w, q_fc, sc_fc);

  std::ofstream f(path, std::ios::binary);
  if (!f.is_open()) return false;
  auto wr_u32 = [&](uint32_t v) { f.write(reinterpret_cast<const char*>(&v), 4); };
  auto wr_f32 = [&](float v) { f.write(reinterpret_cast<const char*>(&v), 4); };
  auto wr_i8v = [&](const std::vector<int8_t>& v) {
    if (!v.empty()) f.write(reinterpret_cast<const char*>(v.data()), static_cast<std::streamsize>(v.size()));
  };
  auto wr_f32v = [&](const std::vector<float>& v) {
    if (!v.empty()) f.write(reinterpret_cast<const char*>(v.data()), static_cast<std::streamsize>(v.size() * 4));
  };

  f.write("DSOCR01\0", 8);
  wr_u32(1u);
  wr_u32(static_cast<uint32_t>(p.ih));
  wr_u32(static_cast<uint32_t>(p.C));
  wr_u32(static_cast<uint32_t>(p.K));
  wr_u32(static_cast<uint32_t>(p.pool_h));
  wr_u32(static_cast<uint32_t>(p.H));
  wr_u32(flags);
  wr_u32(static_cast<uint32_t>(p.V));
  wr_f32(sc_in);
  wr_f32(sc_cv1);
  wr_f32(sc_rnn);
  wr_f32(sc_fc);
  f.write(reinterpret_cast<const char*>(p.vocab.data()), static_cast<std::streamsize>(p.vocab.size()));
  wr_i8v(q_cv1);
  wr_f32v(p.conv_b);
  if (p.use_conv2) {
    wr_f32(sc_cv2);
    wr_i8v(q_cv2);
    wr_f32v(p.conv2_b);
  }
  for (int d = 0; d < p.dirs(); ++d) {
    wr_i8v(q_wih[d]);
    wr_i8v(q_whh[d]);
    wr_f32v(p.b_ih[d]);
    wr_f32v(p.b_hh[d]);
  }
  wr_i8v(q_fc);
  wr_f32v(p.fc_b);
  bytes_out = static_cast<size_t>(f.tellp());
  return f.good();
}

static Params dequant_copy(const Params& p) {
  Params q = p;
  auto rt = [](std::vector<float>& w) {
    std::vector<int8_t> qi; float sc = 1.0f;
    quantize_tensor(w, qi, sc);
    for (size_t i = 0; i < w.size(); ++i) w[i] = static_cast<float>(qi[i]) * sc;
  };
  rt(q.conv_w);
  if (q.use_conv2) rt(q.conv2_w);
  float mx = 0.0f;
  for (int d = 0; d < q.dirs(); ++d) {
    for (float v : q.w_ih[d]) mx = std::max(mx, std::fabs(v));
    for (float v : q.w_hh[d]) mx = std::max(mx, std::fabs(v));
  }
  float rsc = mx > 0.0f ? (mx / 127.0f) : 1.0f;
  for (int d = 0; d < q.dirs(); ++d) {
    for (float& v : q.w_ih[d]) v = std::clamp(std::round(v / rsc), -127.0f, 127.0f) * rsc;
    for (float& v : q.w_hh[d]) v = std::clamp(std::round(v / rsc), -127.0f, 127.0f) * rsc;
  }
  rt(q.fc_w);
  return q;
}

static void eval_dataset(const Params& p, const Dataset& ds, int threads, double& cer_out, double& wer_out,
                         bool show_samples = false) {
  const size_t n = ds.samples.size();
  std::vector<size_t> ed(n, 0), tot(n, 0), word_err(n, 0);
  std::vector<std::string> preds(show_samples ? std::min<size_t>(n, 10) : 0);
  std::atomic<size_t> next_i{0};
  auto worker = [&]() {
    ForwardCache fc;
    while (true) {
      size_t i = next_i.fetch_add(1);
      if (i >= n) break;
      forward_sample(p, ds.samples[i], fc, false);
      std::string pred = ctc_greedy_decode(p, fc.logits, fc.T);
      ed[i] = levenshtein(pred, ds.samples[i].text);
      tot[i] = std::max<size_t>(1, ds.samples[i].text.size());
      word_err[i] = (pred == ds.samples[i].text) ? 0 : 1;
      if (i < preds.size()) preds[i] = pred;
    }
  };
  std::vector<std::thread> ts;
  for (int t = 0; t < threads; ++t) ts.emplace_back(worker);
  for (auto& th : ts) th.join();
  size_t sed = 0, stot = 0, sw = 0;
  for (size_t i = 0; i < n; ++i) { sed += ed[i]; stot += tot[i]; sw += word_err[i]; }
  cer_out = stot ? (100.0 * sed / stot) : 0.0;
  wer_out = n ? (100.0 * sw / n) : 0.0;
  if (show_samples) {
    for (size_t i = 0; i < preds.size(); ++i) {
      std::cout << "    [" << ds.samples[i].text << "] -> [" << preds[i] << "]\n";
    }
  }
}

static bool run_grad_check() {
  std::cout << "Running finite-difference gradient check...\n";
  Params p;
  p.ih = 12; p.C = 2; p.K = 3; p.pool_h = 3; p.H = 4; p.V = 5;
  p.bidir = true; p.maxpool2 = true; p.use_conv2 = true;
  p.vocab = {0, 'a', 'b', 'c', 'd'};
  p.init_random(42);
  Sample s;
  s.w = 16; s.h = 12;
  s.img.resize(16 * 12);
  std::mt19937 rng(7);
  std::uniform_real_distribution<float> u(0.0f, 1.0f);
  for (float& x : s.img) x = u(rng);
  s.target = {1, 2, 1};
  s.text = "aba";

  ForwardCache fc;
  std::vector<float> dl;
  Params g = p; g.zero();
  forward_sample(p, s, fc, true);
  double loss0 = ctc_loss_and_grad(fc, s.target, p.V, dl);
  backward_sample(p, s, fc, dl, g);

  auto check_vec = [&](const char* name, std::vector<float>& w, const std::vector<float>& gw) {
    constexpr float eps = 5e-3f;
    double max_rel = 0.0, worst_fd = 0.0, worst_an = 0.0;
    size_t step = std::max<size_t>(1, w.size() / 8);
    for (size_t i = 0; i < w.size(); i += step) {
      float orig = w[i];
      w[i] = orig + eps;
      forward_sample(p, s, fc, false);
      double lp = ctc_loss_and_grad(fc, s.target, p.V, dl);
      w[i] = orig - eps;
      forward_sample(p, s, fc, false);
      double lm = ctc_loss_and_grad(fc, s.target, p.V, dl);
      w[i] = orig;
      double fd = (lp - lm) / (2.0 * eps);
      double an = gw[i];
      double denom = std::max({1e-3, std::fabs(fd), std::fabs(an)});
      double rel = std::fabs(fd - an) / denom;
      if (rel > max_rel) { max_rel = rel; worst_fd = fd; worst_an = an; }
    }
    std::cout << "  " << name << " max_rel_err=" << max_rel << " (fd=" << worst_fd << " an=" << worst_an << ")\n";
    return max_rel < 0.02;
  };
  bool ok = true;
  ok &= check_vec("conv1_w", p.conv_w, g.conv_w);
  ok &= check_vec("conv1_b", p.conv_b, g.conv_b);
  ok &= check_vec("conv2_w", p.conv2_w, g.conv2_w);
  ok &= check_vec("conv2_b", p.conv2_b, g.conv2_b);
  ok &= check_vec("w_ih[0]", p.w_ih[0], g.w_ih[0]);
  ok &= check_vec("w_hh[0]", p.w_hh[0], g.w_hh[0]);
  ok &= check_vec("w_ih[1]", p.w_ih[1], g.w_ih[1]);
  ok &= check_vec("w_hh[1]", p.w_hh[1], g.w_hh[1]);
  ok &= check_vec("fc_w", p.fc_w, g.fc_w);
  ok &= check_vec("fc_b", p.fc_b, g.fc_b);
  std::cout << "Grad check loss=" << loss0 << " result=" << (ok ? "PASS" : "FAIL") << "\n";
  return ok;
}

}  // namespace

int main(int argc, char** argv) {
  std::string train_path, val_path, out_path = "models/dsocr01_cursive.bin";
  int conv_ch = 16, pool_h = 6, hidden = 96, epochs = 25, batch_sz = 32, threads = 0;
  float lr = 2.5e-3f, wd = 1e-4f;
  bool use_conv2 = true, grad_check = false;
  uint64_t seed = 1337;

  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--grad-check") grad_check = true;
    else if (a == "--train" && i + 1 < argc) train_path = argv[++i];
    else if (a == "--val" && i + 1 < argc) val_path = argv[++i];
    else if (a == "--out" && i + 1 < argc) out_path = argv[++i];
    else if (a == "--conv-ch" && i + 1 < argc) conv_ch = std::atoi(argv[++i]);
    else if (a == "--pool-h" && i + 1 < argc) pool_h = std::atoi(argv[++i]);
    else if (a == "--hidden" && i + 1 < argc) hidden = std::atoi(argv[++i]);
    else if (a == "--epochs" && i + 1 < argc) epochs = std::atoi(argv[++i]);
    else if (a == "--batch" && i + 1 < argc) batch_sz = std::atoi(argv[++i]);
    else if (a == "--lr" && i + 1 < argc) lr = std::strtof(argv[++i], nullptr);
    else if (a == "--wd" && i + 1 < argc) wd = std::strtof(argv[++i], nullptr);
    else if (a == "--threads" && i + 1 < argc) threads = std::atoi(argv[++i]);
    else if (a == "--seed" && i + 1 < argc) seed = std::strtoull(argv[++i], nullptr, 10);
    else if (a == "--no-conv2") use_conv2 = false;
  }

  if (grad_check) return run_grad_check() ? 0 : 1;
  if (train_path.empty() || val_path.empty()) {
    std::cerr << "Usage: train_dsocr01 --train TRAIN.bin --val VAL.bin [--out models/dsocr01_cursive.bin] "
                 "[--conv-ch 16] [--pool-h 6] [--hidden 96] [--epochs 25] [--batch 32] [--lr 0.0025] [--threads N] [--no-conv2]\n";
    return 1;
  }
  if (threads <= 0) threads = std::max(1, static_cast<int>(std::thread::hardware_concurrency()));

  Dataset tr, va;
  if (!load_dataset(train_path, tr) || !load_dataset(val_path, va)) return 2;
  std::cout << "Loaded train=" << tr.samples.size() << " val=" << va.samples.size()
            << " ih=" << tr.input_h << " V=" << tr.vocab.size()
            << " C=" << conv_ch << " pool_h=" << pool_h << " H=" << hidden
            << " conv2=" << (use_conv2 ? 1 : 0) << " threads=" << threads << "\n";

  Params p;
  p.ih = tr.input_h;
  p.C = conv_ch;
  p.K = 3;
  p.pool_h = pool_h;
  p.H = hidden;
  p.V = static_cast<int>(tr.vocab.size());
  p.bidir = true;
  p.maxpool2 = true;
  p.use_conv2 = use_conv2;
  p.vocab = tr.vocab;
  p.init_random(seed);

  AdamWState opt;
  opt.init(p);
  std::mt19937 rng(seed + 1);
  std::vector<size_t> order(tr.samples.size());
  for (size_t i = 0; i < order.size(); ++i) order[i] = i;

  double best_cer = 1e9;
  Params best_p = p;
  Params batch_g = p;
  std::vector<Params> thr_g(threads);
  for (int t = 0; t < threads; ++t) { thr_g[t] = p; thr_g[t].zero(); }
  std::vector<double> thr_loss(threads, 0.0);
  std::vector<int> thr_cnt(threads, 0);

  auto t_start = std::chrono::steady_clock::now();
  for (int ep = 1; ep <= epochs; ++ep) {
    auto ep_t0 = std::chrono::steady_clock::now();
    std::shuffle(order.begin(), order.end(), rng);
    float progress = static_cast<float>(ep - 1) / static_cast<float>(std::max(1, epochs));
    float cur_lr = lr * (0.05f + 0.95f * 0.5f * (1.0f + std::cos(3.14159265f * progress)));

    double ep_loss = 0.0;
    int ep_cnt = 0;
    for (size_t bs = 0; bs < order.size(); bs += static_cast<size_t>(batch_sz)) {
      size_t be = std::min(order.size(), bs + static_cast<size_t>(batch_sz));
      size_t bsz = be - bs;
      int nthr = std::min(threads, static_cast<int>(bsz));
      std::atomic<size_t> cursor{bs};
      std::vector<std::thread> workers;
      workers.reserve(nthr);
      for (int tid = 0; tid < nthr; ++tid) {
        thr_g[tid].zero();
        thr_loss[tid] = 0.0;
        thr_cnt[tid] = 0;
        workers.emplace_back([&, tid]() {
          ForwardCache fc;
          std::vector<float> dl;
          while (true) {
            size_t idx = cursor.fetch_add(1);
            if (idx >= be) break;
            const Sample& sm = tr.samples[order[idx]];
            if (sm.target.empty() || sm.w < 4) continue;
            forward_sample(p, sm, fc, true);
            double l = ctc_loss_and_grad(fc, sm.target, p.V, dl);
            if (!std::isfinite(l) || l <= 0.0) continue;
            backward_sample(p, sm, fc, dl, thr_g[tid]);
            thr_loss[tid] += l;
            ++thr_cnt[tid];
          }
        });
      }
      for (auto& th : workers) th.join();
      int bcnt = 0;
      double bloss = 0.0;
      batch_g.zero();
      for (int tid = 0; tid < nthr; ++tid) {
        if (thr_cnt[tid] == 0) continue;
        batch_g.add_scaled(thr_g[tid], 1.0f);
        bloss += thr_loss[tid];
        bcnt += thr_cnt[tid];
      }
      if (bcnt > 0) {
        batch_g.scale_all(1.0f / static_cast<float>(bcnt));
        opt.update(p, batch_g, cur_lr, wd, 5.0f);
        ep_loss += bloss;
        ep_cnt += bcnt;
      }
    }
    double val_cer = 0.0, val_wer = 0.0;
    eval_dataset(p, va, threads, val_cer, val_wer, ep == 1 || ep % 5 == 0 || ep == epochs);
    double ep_sec = std::chrono::duration<double>(std::chrono::steady_clock::now() - ep_t0).count();
    std::cout << "ep " << std::setw(2) << ep << "/" << epochs
              << " lr=" << std::fixed << std::setprecision(5) << cur_lr
              << " loss=" << std::setprecision(4) << (ep_cnt ? ep_loss / ep_cnt : 0.0)
              << " val_cer=" << std::setprecision(2) << val_cer << "%"
              << " val_wer=" << val_wer << "%"
              << " (" << std::setprecision(1) << ep_sec << "s)" << std::endl;
    if (val_cer < best_cer) {
      best_cer = val_cer;
      best_p = p;
      size_t sz = 0;
      save_dsocr01(best_p, out_path, sz);
    }
  }
  Params qbest = dequant_copy(best_p);
  double qcer = 0.0, qwer = 0.0;
  eval_dataset(qbest, va, threads, qcer, qwer, true);
  size_t out_bytes = 0;
  bool saved = save_dsocr01(best_p, out_path, out_bytes);
  double total_sec = std::chrono::duration<double>(std::chrono::steady_clock::now() - t_start).count();
  std::cout << "DONE in " << std::setprecision(1) << total_sec << "s | best_fp32_cer="
            << std::setprecision(2) << best_cer << "% | int8_val_cer=" << qcer << "% | int8_val_wer="
            << qwer << "% | saved=" << saved << " (" << out_bytes << " bytes -> " << out_path << ")\n";
  return saved ? 0 : 3;
}
