# Stage 1: Build hardened static SPIRV-Tools binaries from source (glibc, non-Android)
FROM python:3.12-slim-bookworm AS spirv-builder

ARG SPIRV_TOOLS_REF=main
ARG SPIRV_HEADERS_REF=main
ARG BUILD_JOBS=2

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        cmake \
        g++ \
        git \
        ninja-build \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
RUN git clone --depth 1 --branch "${SPIRV_TOOLS_REF}" https://github.com/KhronosGroup/SPIRV-Tools.git /src/SPIRV-Tools \
    && git clone --depth 1 --branch "${SPIRV_HEADERS_REF}" https://github.com/KhronosGroup/SPIRV-Headers.git /src/SPIRV-Tools/external/spirv-headers

COPY scripts/harden_validate_cfg.py /src/harden_validate_cfg.py
RUN python3 /src/harden_validate_cfg.py /src/SPIRV-Tools/source/val/validate_cfg.cpp

RUN cmake -S /src/SPIRV-Tools -B /src/build -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DSPIRV-Headers_SOURCE_DIR=/src/SPIRV-Tools/external/spirv-headers \
        -DBUILD_SHARED_LIBS=OFF \
        -DSPIRV_TOOLS_BUILD_STATIC=ON \
        -DSPIRV_SKIP_TESTS=ON \
        -DSPIRV_SKIP_EXECUTABLES=OFF \
        -DSPIRV_BUILD_COMPRESSION=OFF \
        -DSPIRV_BUILD_FUZZER=OFF \
        -DSPIRV_BUILD_LIBFUZZER_TARGETS=OFF \
        -DSPIRV_WERROR=OFF \
    && cmake --build /src/build -j "${BUILD_JOBS}" --target spirv-val spirv-as spirv-dis spirv-cfg \
    && mkdir -p /opt/spirv/bin \
    && install -m 0755 /src/build/tools/spirv-val /src/build/tools/spirv-as /src/build/tools/spirv-dis /src/build/tools/spirv-cfg /opt/spirv/bin/ \
    && printf 'OpCapability Shader\nOpMemoryModel Logical GLSL450\nOpEntryPoint GLCompute %%main "main"\nOpExecutionMode %%main LocalSize 1 1 1\n%%void = OpTypeVoid\n%%fn = OpTypeFunction %%void\n%%main = OpFunction %%void None %%fn\n%%entry = OpLabel\nOpReturn\nOpFunctionEnd\n' > /tmp/smoke.spvasm \
    && /opt/spirv/bin/spirv-as --target-env vulkan1.3 /tmp/smoke.spvasm -o /tmp/smoke.spv \
    && /opt/spirv/bin/spirv-val --target-env vulkan1.3 /tmp/smoke.spv \
    && rm -f /tmp/smoke.spvasm /tmp/smoke.spv

# Stage 2: Minimal non-root FastAPI + Uvicorn runtime (supports Render/Koyeb/Fly $PORT)
FROM python:3.12-slim-bookworm AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PORT=8080 \
    UVICORN_WORKERS=1 \
    PATH="/usr/local/bin:${PATH}"

RUN groupadd --system --gid 10001 spirv \
    && useradd --system --uid 10001 --gid spirv --home /srv/app --shell /usr/sbin/nologin spirv

COPY --from=spirv-builder /opt/spirv/bin/ /usr/local/bin/

WORKDIR /srv/app
COPY requirements.txt /srv/app/requirements.txt
RUN pip install --no-cache-dir -r /srv/app/requirements.txt

COPY app/ /srv/app/app/
COPY tests/ /srv/app/tests/

RUN mkdir -p /srv/data && chown -R spirv:spirv /srv/app /srv/data
USER spirv

EXPOSE 8080

HEALTHCHECK --interval=20s --timeout=5s --start-period=10s --retries=3 \
    CMD python3 -c "import os, urllib.request; p=os.environ.get('PORT','8080'); r=urllib.request.urlopen(f'http://127.0.0.1:{p}/health', timeout=4); assert r.status==200"

CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port \"${PORT:-8080}\" --workers \"${UVICORN_WORKERS:-1}\" --proxy-headers --forwarded-allow-ips='*'"]
