<!-- MarkdownTOC autolink="true" -->

- [eCapture 工作原理](#ecapture-工作原理)
- [eCapture 系统架构](#ecapture-系统架构)
- [编译方法](#编译方法)
    - [编译环境](#编译环境)
    - [未开启BTF的编译](#未开启btf的编译)
    - [交叉编译](#交叉编译)
- [原理](#原理)
    - [eBPF技术](#ebpf技术)
    - [eBPF学习资料](#ebpf学习资料)
<!-- /MarkdownTOC -->
----

# eCapture 系统架构

![eCapture 系统架构](../images/ecapture-architecture.png)

# eCapture 工作原理

![eCapture 工作原理](../images/how-ecapture-works.png)

## 自行编译

编译、链接、测试和 eBPF 生成必须在 Linux 主机上执行；macOS 和 Windows
仅用于编辑。具体依赖见下面的工具链和编译环境说明。

# 编译方法

针对个别程序使用的openssl类库是静态编译，也可以自行修改源码实现。若函数名不在符号表里，也可以自行反编译找到函数的offset偏移地址，填写到
`UAddress`
属性上，进行编译。
最低内核按架构区分：x86_64 为 4.18，aarch64 为 5.5，LoongArch64 为
6.6；LoongArch64 仅支持 Linux，Android 仍只支持 x86_64/aarch64。
**推荐使用`UBUNTU 20.04` 及以上版本的Linux测试。**

> **Note**
>
> Android版本编译方法见 [eCapture旁观者：Android HTTPS明文抓包](https://mp.weixin.qq.com/s/KWm5d0uuzOzReRtr9PmuWQ)

## 工具链版本

* golang 1.26.12 以上
* clang 9.0 以上
* cmake 3.18.4 以上
* clang backend: llvm 9.0 以上
* kernel config:CONFIG_DEBUG_INFO_BTF=y (可选，2022-04-17增加)

## 编译环境

### ubuntu

如果你使用的是ubuntu 20.04以及更新版本，可以使用一条命令即可完成编译环境的初始化。

```shell
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/gojue/ecapture/master/builder/init_env.sh)"
```

脚本默认准备本机架构。在已有仓库中，可在 Ubuntu 24.04 x86_64 上执行
`TARGET_ARCH=loong64 bash builder/init_env.sh`，安装交叉工具链并准备目标内核和
BTF 输入；也支持 `TARGET_ARCH=amd64` 或 `arm64`。完成后，按脚本输出设置
环境变量并执行构建命令。

### 其他Linux

编译环境除了上面`工具链版本`列出的软件外，还需要以下软件，请自行安装。

* linux-tools-common
* linux-tools-generic
* pkgconf
* libelf-dev

**克隆仓库代码，并进行编译**

构建会把仓库固定版本的 libpcap 编译到 `.build/` 下按架构隔离的目录，不会安装或覆盖系统 libpcap。

```shell
git clone --recurse-submodules git@github.com:gojue/ecapture.git
cd ecapture
make
bin/ecapture
```

如果你在中国，可以在`make`编译之前，设定GOPROXY来加速eCapture依赖的go package的安装。

```shell
export GOPROXY=https://goproxy.cn
```

## 未开启BTF的编译

目标系统没有内核 BTF 时，使用 `make nocore`。non-CO-RE 构建需要准备与目标
内核兼容的头文件；切换资源模式前先清理。以下命令在已初始化子模块的仓库中执行：

```shell
make clean
make nocore
bin/ecapture --help
```

## 交叉编译

### 内核头文件

要交叉编译eCapture工具，您需要安装目标体系结构的内核头文件。需要安装`linux-source`软件包。

```shell
kernel_ver=`uname -r | cut -d'-' -f 1`
sudo apt-get install -y linux-source-$kernel_ver
cd /usr/src
source_file=$(find . -maxdepth 1 -name "*linux-source*.tar.bz2")
source_dir=$(echo "$source_file" | sed 's/\.tar\.bz2//g')  
sudo tar -xf $source_file
cd $source_dir
test -f .config || yes "" | sudo make oldconfig
```

### ToolChains

在amd64架构下，交叉编译aarch64架构的二进制文件，需要安装gcc-aarch64-linux-gnu工具链。同样，在aarch64架构下，交叉编译amd64架构的二进制文件，需要安装gcc-x86-64-linux-gnu工具链。

* amd64 arch: gcc-aarch64-linux-gnu
* arm64 arch: gcc-x86-64-linux-gnu

### 编译命令

用 `TARGET_ARCH=amd64`、`arm64` 或 `loong64` 选择产物的目标架构；
未指定时使用构建主机的架构。例如，在 Ubuntu `amd64` 上构建 `arm64` 产物：

```shell
make clean TARGET_ARCH=arm64
TARGET_ARCH=arm64 make
```

`CROSS_ARCH` 作为旧参数继续兼容；仅在未指定 `TARGET_ARCH` 时生效。
同时指定两个参数时，以 `TARGET_ARCH` 为准。
`make env` 显示的 `TARGET_MACHINE_ARCH` 使用工具链命名（`x86_64`、
`aarch64` 或 `loongarch64`）。

### Loong64

Loong64 支持 Ubuntu 24.04 x86_64 交叉构建和 Debian 13+ 原生构建，
统一使用 LLVM/Clang/LLD 22.1.8。公开入口是
`TARGET_ARCH=loong64`；Linux Kbuild 名称为 `loongarch`，Clang 与 sysroot target
为 `loongarch64-linux-gnu`，三者不可混用。

```shell
TARGET_ARCH=loong64 bash builder/init_env.sh
# 应用初始化脚本打印的环境变量。
make clean && make all
```

软件包、wrapper 参数、BTF 来源、静态 PIE 验收和运行时验证限制见
[Loong64 构建与验证](loong64-support.md)。

## 测试

维护中的 TLS、GoTLS 和 GnuTLS E2E 使用本地确定性流量，需要 root，支持
Ubuntu 22.04+ 或 Debian 13+；最低内核为 x86_64 4.18、aarch64 5.5、
LoongArch64 6.6。完成 Linux 构建后执行：

```shell
sudo make e2e-linux
```

依赖、Android 测试、输出断言和产物规则见 [E2E 指南](../test/e2e/README.md)。
单元测试、race、生产标签 lint 和构建门禁见 [构建与验证指南](agent/build-test.md)。

# 原理

## eBPF技术

参考[ebpf](https://ebpf.io)官网的介绍

## eBPF学习资料

* [eBPF PDF资料精选](https://github.com/gojue/ebpf-slide)
* [CFC4N的博客](https://www.cnxct.com)
