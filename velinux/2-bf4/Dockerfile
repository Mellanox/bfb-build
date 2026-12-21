# veLinux 2 (Debian edition, "lyra") runtime image for BlueField-4.
# The base image is supplied by the user (DOCKER_IMAGE_URL, see bfb-build); DOCA comes
# from the DOCA repository bfb-build writes to repos/00.doca.list (DOCA_REPO_URL).
ARG DOCKER_IMAGE_URL
FROM --platform=linux/arm64 ${DOCKER_IMAGE_URL}

ENV DEBIAN_FRONTEND="noninteractive" FLASH_KERNEL_SKIP="yes" RUN_FW_UPDATER="no"

# repos/velinux.sources replaces the base image's "[trusted=yes]" veLinux source with one
# verified against the veLinux archive keyring that ships in the image.
ADD qemu-aarch64-static /usr/bin/
ADD repos/ /etc/apt/sources.list.d/
ADD apt-preferences /etc/apt/preferences.d/99doca
ADD --chown=0:0 --chmod=644 https://download.docker.com/linux/debian/gpg /etc/apt/keyrings/docker.asc
ADD --chown=0:0 --chmod=644 https://prod-cdn.packages.k8s.io/repositories/isv:/kubernetes:/core:/stable:/v1.34/deb/Release.key /etc/apt/keyrings/kubernetes.asc

RUN rm -f /etc/apt/sources.list.d/velinux.cn.list && \
    apt-get clean -y && \
    apt-get update -y && \
    apt-get install -y ca-certificates locales && \
    sed -i -e 's/# en_US.UTF-8 UTF-8/en_US.UTF-8 UTF-8/' /etc/locale.gen && \
    dpkg-reconfigure locales && \
    apt-get autoremove --purge -y \
        snapd \
        plymouth \
    && \
    # a base image made from a provisioned VM may carry a vagrant account and SSH host
    # keys: drop them (ssh.service regenerates the keys on first boot)
    (deluser --remove-home vagrant || true) && \
    rm -f /etc/sudoers.d/vagrant /etc/ssh/ssh_host_* && \
    rm -rf /root/.ssh && \
    apt-get upgrade -y && \
    apt-get install -y \
        acpid \
        bash-completion \
        bc \
        bridge-utils \
        bsdextrautils \
        build-essential \
        conntrack \
        containerd.io \
        cri-tools \
        curl \
        dc \
        dmidecode \
        dnsmasq \
        docker-ce \
        docker-ce-cli \
        dosfstools \
        dracut \
        dracut-network \
        ebtables \
        edac-utils \
        efibootmgr \
        ethtool \
        fdisk \
        file \
        gawk \
        grub-efi \
        grub-efi-arm64-bin \
        grub-efi-arm64-signed \
        i2c-tools \
        ifenslave \
        iperf3 \
        ipmitool \
        iptables-persistent \
        iputils-arping \
        iputils-ping \
        iputils-tracepath \
        irqbalance \
        isc-dhcp-client \
        jq \
        kexec-tools \
        kubeadm \
        kubelet \
        kubernetes-cni \
        less \
        libatm1 \
        libev4 \
        libgdbm-dev \
        libhugetlbfs-bin \
        lldpd \
        lm-sensors \
        lsb-release \
        mmc-utils \
        mstflint \
        mtools \
        net-tools \
        network-manager \
        nfs-common \
        nftables \
        ntpsec \
        nvme-cli \
        parted \
        pciutils \
        pkexec \
        python3-netifaces \
        python3-pip \
        python3-twisted \
        python3.11 \
        rasdaemon \
        rsync \
        rsyslog \
        shim-signed \
        software-properties-common \
        spdk \
        spdk-rpc \
        spdk-dev \
        ssh \
        sshpass \
        sudo \
        sysstat \
        tcpdump \
        unzip \
        usbutils \
        util-linux-extra \
        uuid \
        uuid-runtime \
        vim \
        vim-common \
        watchdog \
        wget \
        xorriso \
        xxd \
        zip \
        zstd \
        libyara9 \
        libteec1 \
#DOCA Packages
        doca-runtime \
        doca-devel \
        mlnx-snap \
        mlnx-libsnap \
        strongswan \
    && \
    # doca-installer: no weak dependencies, so rshim (Recommends on arm64) stays out of the image
    apt-get install -y --no-install-recommends doca-installer && \
    # the kernel of the BFB comes with doca-runtime-kernel: drop the base image's
    # default kernel (and the meta packages that pull it back) and hold ours,
    # create_bfb and the installer expect exactly one kernel
    doca_kernel="$(dpkg-query -W -f='${Depends}' doca-runtime-kernel | tr ',' '\n' | grep -o 'linux-image-[^ ]*' | head -1)" && \
    test -n "${doca_kernel}" && \
    old_kernel_pkgs="$(dpkg-query -W -f='${Package}\n' 'linux-image-*' 'linux-headers-*' 'linux-kbuild-*' 2>/dev/null | grep -v -F "${doca_kernel#linux-image-}" || true)" && \
    { test -z "${old_kernel_pkgs}" || apt-get purge -y ${old_kernel_pkgs}; } && \
    test "$(ls /lib/modules | wc -l)" -eq 1 && \
    apt-mark hold ${doca_kernel} && \
    apt-get clean -y && \
    rm -rf /var/lib/apt/lists/* /usr/lib/systemd/system/kubelet.service.d/10-kubeadm.conf && \
    rm -f /var/lib/dbus/machine-id && \
    truncate -s0 /etc/machine-id && \
    sed -i -e "s/FORCE_MODE=.*/FORCE_MODE=yes/" /etc/infiniband/openib.conf && \
    sed -i -r -e "s/^(MACAddressPolicy.*)/# \1/" /usr/lib/systemd/network/99-default.link && \
    (update-pciids || true) && \
    wget -qO - https://linux.mellanox.com/public/repo/doca/GPG-KEY-Mellanox.pub | apt-key add -

# Manage system services
RUN systemctl enable NetworkManager.service || true
RUN systemctl enable NetworkManager-wait-online.service || true
RUN systemctl enable networking.service || true
RUN systemctl enable mlnx_snap.service || true
RUN systemctl enable acpid.service || true
RUN systemctl enable set_emu_param.service || true
RUN systemctl enable mlx-openipmi.service || true
RUN systemctl enable mlx_ipmid.service || true
RUN systemctl enable mst || true
RUN systemctl disable openvswitch-ipsec || true
RUN systemctl disable srp_daemon.service || true
RUN systemctl disable ibacm.service || true
RUN systemctl disable opensmd.service || true
RUN systemctl disable unattended-upgrades.service || true
RUN systemctl disable apt-daily-upgrade.timer || true
RUN systemctl disable docker.service || true
RUN systemctl disable docker.socket || true
RUN systemctl disable kubelet.service || true
RUN systemctl disable containerd.service || true
RUN systemctl disable ModemManager.service || true
RUN systemctl disable spdk_tgt.service || true

ADD 10-mlx-console-messages.conf /etc/sysctl.d/
ADD install.env /root/workspace/install.env/
ADD install.sh create_bfb /root/workspace/

# Copy boot bits from rootfs to EFI partition (removable-media fallback path);
# the installer's grub-install populates \EFI\velinux\ on the target.
RUN mkdir -p /boot/efi/EFI/BOOT; \
    cp /usr/lib/shim/shimaa64.efi.signed /boot/efi/EFI/BOOT/BOOTAA64.EFI; \
    cp /usr/lib/shim/mmaa64.efi /usr/lib/shim/fbaa64.efi /boot/efi/EFI/BOOT/
