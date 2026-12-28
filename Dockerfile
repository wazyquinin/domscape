# Multi-stage minimal image for DOMScape (zero-pixel AI-agent-native web browser)
FROM debian:bookworm-slim AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake ninja-build git pkg-config ca-certificates \
    libssl-dev zlib1g-dev libbrotli-dev libzstd-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY CMakeLists.txt LICENSE THIRD_PARTY_NOTICES.txt ./
COPY src/ src/
COPY plugin/plugin.json plugin/
COPY models/dsocr01_cursive.bin models/

RUN cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF \
    && cmake --build build --target domscape -j4 \
    && strip -s build/domscape

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates libssl3 zlib1g libbrotli1 libzstd1 libstdc++6 libgcc-s1 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 10001 -s /usr/sbin/nologin domscape

COPY --from=builder /src/build/domscape /usr/local/bin/domscape
COPY --from=builder /src/models/dsocr01_cursive.bin /usr/local/share/domscape/models/dsocr01_cursive.bin
COPY --from=builder /src/LICENSE /src/THIRD_PARTY_NOTICES.txt /usr/local/share/doc/domscape/

USER domscape
WORKDIR /home/domscape
EXPOSE 9222

ENTRYPOINT ["domscape"]
CMD ["mcp"]
