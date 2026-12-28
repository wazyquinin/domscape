cmake_minimum_required(VERSION 3.20)
set(CMAKE_POLICY_VERSION_MINIMUM 3.5)

set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS plugin/plugin.json)
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/plugin/plugin.json" DOMSCAPE_MANIFEST)
string(JSON DOMSCAPE_VERSION GET "${DOMSCAPE_MANIFEST}" version)
project(domscape VERSION ${DOMSCAPE_VERSION} LANGUAGES C CXX)
set(DOMSCAPE_SANITIZERS "" CACHE STRING "Compiler sanitizers, e.g. address,undefined or thread")
if(DOMSCAPE_SANITIZERS)
  add_compile_options(-fsanitize=${DOMSCAPE_SANITIZERS} -fno-omit-frame-pointer -fno-sanitize-recover=all)
  add_link_options(-fsanitize=${DOMSCAPE_SANITIZERS})
endif()

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_C_STANDARD 11)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

include(FetchContent)
include(CTest)

find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(ZLIB REQUIRED)
find_package(Iconv REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(BROTLI REQUIRED IMPORTED_TARGET libbrotlidec libbrotlicommon)
pkg_check_modules(ZSTD REQUIRED IMPORTED_TARGET libzstd)

# Release LTO (uses gcc-ar/gcc-ranlib automatically on GCC)
set(AIB_IS_RELEASE FALSE)
if(CMAKE_BUILD_TYPE STREQUAL "Release" OR CMAKE_BUILD_TYPE STREQUAL "MinSizeRel")
  set(AIB_IS_RELEASE TRUE)
  include(CheckIPOSupported)
  check_ipo_supported(RESULT AIB_IPO_OK OUTPUT AIB_IPO_ERR)
  if(AIB_IPO_OK)
    set(CMAKE_INTERPROCEDURAL_OPTIMIZATION ON)
  else()
    message(STATUS "IPO/LTO disabled: ${AIB_IPO_ERR}")
  endif()
endif()

# ---- Ultra-Stripped Static Dependencies (pinned tags, EXCLUDE_FROM_ALL) ----
# Note: nlohmann/json v3.12.0 was replaced completely by in-house src/core/json.{hpp,cpp}.

# ada (WHATWG URL parser - only url_aggregator kept via LTO + gc-sections)
set(ADA_TESTING OFF CACHE BOOL "" FORCE)
set(ADA_TOOLS OFF CACHE BOOL "" FORCE)
set(ADA_BENCHMARKS OFF CACHE BOOL "" FORCE)
set(ADA_INCLUDE_URL_PATTERN OFF CACHE BOOL "" FORCE)
FetchContent_Declare(
  ada
  GIT_REPOSITORY https://github.com/ada-url/ada.git
  GIT_TAG v4.1.1
  GIT_SHALLOW TRUE
  EXCLUDE_FROM_ALL
)

# lexbor (HTML5 parser ONLY - direct 5-module static build: core, dom, html, ns, tag)
FetchContent_Declare(
  lexbor
  GIT_REPOSITORY https://github.com/lexbor/lexbor.git
  GIT_TAG v3.0.1
  GIT_SHALLOW TRUE
  SOURCE_SUBDIR __aib_skip__
  EXCLUDE_FROM_ALL
)

# quickjs-ng (core libqjs ONLY - no qjs CLI, qjsc, qjs-libc, or test runners)
set(QJS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(QJS_BUILD_CLI_STATIC OFF CACHE BOOL "" FORCE)
set(QJS_BUILD_CLI_WITH_MIMALLOC OFF CACHE BOOL "" FORCE)
set(QJS_ENABLE_INSTALL OFF CACHE BOOL "" FORCE)
FetchContent_Declare(
  quickjs
  GIT_REPOSITORY https://github.com/quickjs-ng/quickjs.git
  GIT_TAG v0.19.0
  GIT_SHALLOW TRUE
  EXCLUDE_FROM_ALL
)

# nghttp2 (HTTP/2 client library ONLY - server/debug stripped via LTO + gc-sections)
set(BUILD_STATIC_LIBS ON CACHE BOOL "" FORCE)
set(ENABLE_LIB_ONLY ON CACHE BOOL "" FORCE)
set(ENABLE_SHARED_LIB OFF CACHE BOOL "" FORCE)
set(ENABLE_STATIC_LIB ON CACHE BOOL "" FORCE)
set(ENABLE_DOC OFF CACHE BOOL "" FORCE)
set(ENABLE_FAILMALLOC OFF CACHE BOOL "" FORCE)
set(ENABLE_WERROR OFF CACHE BOOL "" FORCE)
set(WITH_LIBXML2 OFF CACHE BOOL "" FORCE)
set(WITH_JEMALLOC OFF CACHE BOOL "" FORCE)
set(WITH_LIBBPF OFF CACHE BOOL "" FORCE)
FetchContent_Declare(
  nghttp2
  GIT_REPOSITORY https://github.com/nghttp2/nghttp2.git
  GIT_TAG v1.72.0
  GIT_SHALLOW TRUE
  EXCLUDE_FROM_ALL
)

FetchContent_MakeAvailable(ada lexbor quickjs nghttp2)

if(TARGET nghttp2_static)
  set(AIB_NGHTTP2_TARGET nghttp2_static)
elseif(TARGET nghttp2::nghttp2_static)
  set(AIB_NGHTTP2_TARGET nghttp2::nghttp2_static)
elseif(TARGET nghttp2)
  set(AIB_NGHTTP2_TARGET nghttp2)
else()
  message(FATAL_ERROR "Could not locate nghttp2 target")
endif()

file(GLOB_RECURSE AIB_LEXBOR_SRCS CONFIGURE_DEPENDS
  "${lexbor_SOURCE_DIR}/source/lexbor/core/*.c"
  "${lexbor_SOURCE_DIR}/source/lexbor/dom/*.c"
  "${lexbor_SOURCE_DIR}/source/lexbor/html/*.c"
  "${lexbor_SOURCE_DIR}/source/lexbor/ns/*.c"
  "${lexbor_SOURCE_DIR}/source/lexbor/tag/*.c"
)
if(WIN32)
  file(GLOB_RECURSE AIB_LEXBOR_PORT_SRCS CONFIGURE_DEPENDS
    "${lexbor_SOURCE_DIR}/source/lexbor/ports/windows_nt/lexbor/core/*.c"
  )
else()
  file(GLOB_RECURSE AIB_LEXBOR_PORT_SRCS CONFIGURE_DEPENDS
    "${lexbor_SOURCE_DIR}/source/lexbor/ports/posix/lexbor/core/*.c"
  )
endif()
add_library(lexbor_ai STATIC EXCLUDE_FROM_ALL ${AIB_LEXBOR_SRCS} ${AIB_LEXBOR_PORT_SRCS})
target_include_directories(lexbor_ai PUBLIC "${lexbor_SOURCE_DIR}/source")
target_compile_definitions(lexbor_ai PUBLIC LEXBOR_STATIC PRIVATE LEXBOR_WITHOUT_THREADS=1)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  target_compile_definitions(lexbor_ai PRIVATE _POSIX_C_SOURCE=199309L)
endif()
if(UNIX)
  target_link_libraries(lexbor_ai PRIVATE m)
endif()
set(AIB_LEXBOR_TARGET lexbor_ai)
set(AIB_LEXBOR_MODULES lexbor_ai)

if(TARGET qjs)
  set(AIB_QJS_TARGET qjs)
elseif(TARGET quickjs)
  set(AIB_QJS_TARGET quickjs)
else()
  message(FATAL_ERROR "Could not locate quickjs target")
endif()

# Apply size & dead-section stripping flags to static dependency libraries in Release (-O2 for QuickJS-ng speed)
if(AIB_IS_RELEASE)
  set(AIB_DEP_OPT_FLAGS -Os -DNDEBUG -ffunction-sections -fdata-sections -fvisibility=hidden)
  foreach(_dep_tgt ${AIB_LEXBOR_MODULES} ${AIB_NGHTTP2_TARGET} ada)
    if(TARGET ${_dep_tgt})
      target_compile_options(${_dep_tgt} PRIVATE ${AIB_DEP_OPT_FLAGS})
    endif()
  endforeach()
  if(TARGET ${AIB_QJS_TARGET})
    target_compile_options(${AIB_QJS_TARGET} PRIVATE -O2 -DNDEBUG -ffunction-sections -fdata-sections -fvisibility=hidden)
  endif()
  foreach(_c_dep_tgt ${AIB_LEXBOR_MODULES} ${AIB_QJS_TARGET} ${AIB_NGHTTP2_TARGET})
    if(TARGET ${_c_dep_tgt})
      target_compile_options(${_c_dep_tgt} PRIVATE -fno-asynchronous-unwind-tables -fno-unwind-tables)
    endif()
  endforeach()
  if(TARGET ada)
    target_compile_options(ada PRIVATE -fno-rtti)
  endif()
  # Upstream nghttp2/CMakeLists.txt explicitly strips -DNDEBUG from CMAKE_C_FLAGS_RELEASE
  target_compile_definitions(${AIB_NGHTTP2_TARGET} PRIVATE NDEBUG)
endif()

# ---- Core Library ----
add_library(domscape_core STATIC
  src/agent/agent_runtime.cpp
  src/agent/workflows.cpp
  src/core/json.cpp
  src/core/url.cpp
  src/core/cookies.cpp
  src/core/security.cpp
  src/core/site_isolation.cpp
  src/core/auth_profile.cpp
  src/net/decompression.cpp
  src/net/page_cache.cpp
  src/net/proxy.cpp
  src/net/robots.cpp
  src/net/tls_socket.cpp
  src/net/websocket.cpp
  src/net/webrtc_pseudo.cpp
  src/net/async_dns.cpp
  src/net/async_fetcher.cpp
  src/net/http_client.cpp
  src/net/charset.cpp
  src/agent_dom/compiler.cpp
  src/agent_dom/diff_engine.cpp
  src/extract/agent_tools.cpp
  src/extract/fast_html_extractor.cpp
  src/extract/av_decoder.cpp
  src/extract/media_inspector.cpp
  src/extract/native_ocr.cpp
  src/extract/official_api_adapter.cpp
  src/extract/pdf_extractor.cpp
  src/extract/research_extractor.cpp
  src/engine/dom_tree.cpp
  src/engine/style_engine.cpp
  src/engine/layout_engine.cpp
  src/engine/canvas_engine.cpp
  src/engine/glsl_vm.cpp
  src/engine/form_engine.cpp
  src/engine/wasm_runtime.cpp
  src/engine/service_worker.cpp
  src/engine/js_engine.cpp
  src/engine/js_bootstrap.cpp
  src/engine/ai_tab.cpp
  src/engine/browser_engine.cpp
  src/engine/research.cpp
  src/visual/gpu_manager.cpp
  src/visual/font_engine.cpp
  src/visual/native_renderer.cpp
  src/visual/visual_worker.cpp
  src/cdp/cdp_server.cpp
  src/mcp/jsonrpc.cpp
  src/mcp/mcp_server.cpp
)

target_compile_definitions(domscape_core PUBLIC DOMSCAPE_VERSION="${PROJECT_VERSION}")

target_include_directories(domscape_core PUBLIC
  ${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_compile_options(domscape_core PRIVATE -Wall -Wextra -Wno-missing-field-initializers)

if(AIB_IS_RELEASE)
  target_compile_options(domscape_core PRIVATE -ffunction-sections -fdata-sections -fvisibility=hidden -fno-rtti)
  # -Os for cold/orchestration code, -O2 strictly for hot DOM/selector/style/HTTP loops
  set_source_files_properties(
    src/agent/agent_runtime.cpp
    src/agent/workflows.cpp
    src/core/json.cpp
    src/core/url.cpp
    src/core/security.cpp
    src/core/site_isolation.cpp
    src/core/auth_profile.cpp
    src/core/cookies.cpp
    src/net/decompression.cpp
    src/net/page_cache.cpp
    src/net/proxy.cpp
    src/net/robots.cpp
    src/net/tls_socket.cpp
    src/net/websocket.cpp
    src/net/webrtc_pseudo.cpp
    src/net/async_dns.cpp
    src/agent_dom/compiler.cpp
    src/agent_dom/diff_engine.cpp
    src/mcp/jsonrpc.cpp
    src/mcp/mcp_server.cpp
    src/extract/agent_tools.cpp
    src/extract/av_decoder.cpp
    src/extract/media_inspector.cpp
    src/extract/native_ocr.cpp
    src/extract/pdf_extractor.cpp
    src/extract/official_api_adapter.cpp
    src/extract/research_extractor.cpp
    src/engine/form_engine.cpp
    src/engine/ai_tab.cpp
    src/engine/browser_engine.cpp
    src/engine/research.cpp
    src/engine/layout_engine.cpp
    src/engine/canvas_engine.cpp
    src/engine/service_worker.cpp
    src/visual/gpu_manager.cpp
    src/visual/native_renderer.cpp
    src/visual/visual_worker.cpp
    src/cdp/cdp_server.cpp
    src/engine/js_engine.cpp
    PROPERTIES COMPILE_OPTIONS "-Os"
  )
  set_source_files_properties(
    src/engine/dom_tree.cpp
    src/engine/style_engine.cpp
    src/engine/wasm_runtime.cpp
    src/engine/glsl_vm.cpp
    src/visual/font_engine.cpp
    src/net/http_client.cpp
    src/net/async_fetcher.cpp
    src/extract/fast_html_extractor.cpp
    PROPERTIES COMPILE_OPTIONS "-O2"
  )
endif()

target_link_libraries(domscape_core PUBLIC
  ada::ada
  ${AIB_LEXBOR_TARGET}
  ${AIB_QJS_TARGET}
  ${AIB_NGHTTP2_TARGET}
  OpenSSL::SSL
  OpenSSL::Crypto
  ZLIB::ZLIB
  Iconv::Iconv
  PkgConfig::BROTLI
  PkgConfig::ZSTD
  Threads::Threads
)

if(AIB_NGHTTP2_TARGET STREQUAL "nghttp2_static" OR AIB_NGHTTP2_TARGET STREQUAL "nghttp2::nghttp2_static")
  target_compile_definitions(domscape_core PUBLIC NGHTTP2_STATICLIB)
endif()

# ---- Main Binary ----
add_executable(domscape src/main.cpp)
target_link_libraries(domscape PRIVATE domscape_core)
target_compile_options(domscape PRIVATE -Wall -Wextra)
if(AIB_IS_RELEASE)
  target_compile_options(domscape PRIVATE -Os -ffunction-sections -fdata-sections -fvisibility=hidden -fno-rtti)
  if(APPLE)
    target_link_options(domscape PRIVATE -Wl,-dead_strip)
  else()
    target_link_options(domscape PRIVATE -Wl,--gc-sections -Wl,--as-needed -Wl,-O1 -Wl,-s)
    # Distributions that build PIE by default (Ubuntu) otherwise add about 300 KB of relocations.
    include(CheckLinkerFlag)
    check_linker_flag(CXX -Wl,-z,pack-relative-relocs AIB_HAS_RELR)
    if(AIB_HAS_RELR)
      target_link_options(domscape PRIVATE -Wl,-z,pack-relative-relocs)
    endif()
  endif()
endif()

# ---- Unit Tests ----
if(BUILD_TESTING)
  add_executable(domscape_tests tests/test_unit.cpp)
  target_link_libraries(domscape_tests PRIVATE domscape_core)
  target_compile_options(domscape_tests PRIVATE -Wall -Wextra)
  if(DOMSCAPE_SANITIZERS)
    target_compile_definitions(domscape_tests PRIVATE DOMSCAPE_INSTRUMENTED=1)
  endif()
  if(AIB_IS_RELEASE)
    target_compile_options(domscape_tests PRIVATE -ffunction-sections -fdata-sections -fno-rtti)
    if(APPLE)
      target_link_options(domscape_tests PRIVATE -Wl,-dead_strip)
    else()
      target_link_options(domscape_tests PRIVATE -Wl,--gc-sections -Wl,--as-needed)
    endif()
  endif()
  add_test(NAME unit_tests COMMAND domscape_tests)
endif()

# ---- Install Rules ----
install(TARGETS domscape RUNTIME DESTINATION bin)
install(FILES LICENSE THIRD_PARTY_NOTICES.txt DESTINATION share/doc/domscape)
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/models/dsocr01_cursive.bin")
  install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/models/dsocr01_cursive.bin"
          DESTINATION share/domscape/models)
endif()
