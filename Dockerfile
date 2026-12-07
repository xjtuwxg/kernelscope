# kernelscope (kscope) + everything needed to build and run xv6 (x86-64 and RISC-V), on any host.
#
#   docker build -t kernelscope .
#   cd your-xv6-dir
#   docker run --rm -it -p 8461:8461 -v "$PWD":/xv6 kernelscope
#   open http://localhost:8461
#
# Works on Apple Silicon too: the image is arm64 there and uses the
# x86-64 cross compiler (QEMU emulates the guest either way).
FROM ubuntu:24.04

ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        make gcc libc6-dev perl python3 python3-aiohttp \
        qemu-system-x86 qemu-system-misc gdb-multiarch gcc-riscv64-linux-gnu \
    && if [ "$(dpkg --print-architecture)" = "amd64" ]; then \
           apt-get install -y --no-install-recommends gdb; \
       else \
           apt-get install -y --no-install-recommends gcc-x86-64-linux-gnu binutils-x86-64-linux-gnu; \
       fi \
    && rm -rf /var/lib/apt/lists/*

COPY kernelscope /opt/kernelscope/kernelscope
ENV PYTHONPATH=/opt/kernelscope PYTHONUNBUFFERED=1

WORKDIR /xv6
EXPOSE 8461
# --host 0.0.0.0 so the port is reachable from the host; RAM file goes to /tmp
# because Docker's default /dev/shm (64 MB) is smaller than the guest's RAM.
ENTRYPOINT ["python3", "-m", "kernelscope", "--host", "0.0.0.0", "--port", "8461", "--no-browser"]
CMD ["/xv6"]
