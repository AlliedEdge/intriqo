FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09 AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake libpcap-dev pkg-config && rm -rf /var/lib/apt/lists/*
WORKDIR /source
COPY CMakeLists.txt .
COPY engine engine
RUN cmake -S . -B /build -DCMAKE_BUILD_TYPE=Release -DINTRIQO_BUILD_TESTS=OFF \
    && cmake --build /build --target intriqo-engine --parallel 4

FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
RUN apt-get update && apt-get install -y --no-install-recommends libpcap0.8t64 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /build/engine/intriqo-engine /usr/local/bin/
RUN install -d -o 10001 -g 10001 -m 2770 /capture /features
RUN mkdir /sensor-health
COPY deploy/compose/sensor.sh /usr/local/bin/intriqo-sensor
ENTRYPOINT ["/usr/local/bin/intriqo-sensor"]
