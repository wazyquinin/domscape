#pragma once

#include "core/types.hpp"
#include "engine/ai_tab.hpp"

namespace aib {

// Pure-C++ zero-Chrome pseudo-visual PNG renderer with Set-of-Marks (@eN) overlay.
// Renders computed LayoutEngine boxes, backgrounds, borders, <canvas> pixel buffers,
// visible text (5x7 bitmap font), and optional color-coded @eN badges without spawning Chromium.
class NativeRenderer {
 public:
  static ScreenshotResult render(AiTab& tab, const ScreenshotOptions& opts);
};

}  // namespace aib
