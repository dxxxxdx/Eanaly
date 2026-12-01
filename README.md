# Eanaly

命令行 ELF 分析工具，导出段布局和符号信息，便于查看固件的代码、只读数据、初始化数据和零初始化数据。

## 下载即用

可执行文件已经包含 Python 和运行依赖，无需安装 Python 或 pip。

| 系统 | 推荐下载 | 单文件 |
| --- | --- | --- |
| Windows 10 / 11，64 位 Intel / AMD | [Windows 压缩包](dist/eanaly-windows-x86_64.zip) | [eanaly.exe](dist/eanaly.exe) |
| Linux x86_64，glibc 2.31 或更新版本 | [Linux 压缩包](dist/eanaly-linux-x86_64.tar.gz) | [eanaly](dist/eanaly) |

在 GitHub 文件页面点击下载按钮即可保存对应文件。

### Windows

解压 Windows 压缩包后，将 `.elf` 文件拖到 `run.bat` 上即可分析。也可以把一个 `.elf` 文件放在程序旁边，双击 `run.bat`；窗口会保留以便查看结果。

在 PowerShell 中也可以运行：

```powershell
.\eanaly.exe "C:\firmware\firmware.elf"
```

### Linux

```bash
tar -xzf eanaly-linux-x86_64.tar.gz
cd eanaly-linux-x86_64
./eanaly /path/to/firmware.elf
```

如果单独下载的文件没有执行权限，先执行 `chmod +x eanaly`。

## 输入和输出

可以传入 ELF 文件路径，或者只含一个 `.elf` 文件的目录。不传参数时，先查找当前目录的 `*.elf`；若没有，再递归查找当前目录下 `build` 文件夹中的 `*.elf`。遇到多个候选文件时，需要明确指定目标。

输出位于**运行命令时所在目录**下的 `elf_layout_output` 文件夹。通过 `run.bat` 启动时，输出位于该脚本所在目录。

- `sections.csv`：具有内存分配标志的段，包括大小、运行地址、装载地址、镜像字节数、标志和类别。
- `symbols.csv`：对应段内的符号，包括名称、类型、大小和地址。仅在目标 ELF 存在可导出的符号时生成。

## 运行源码

使用 Python 3.11 或更新版本，在项目虚拟环境中安装依赖后运行：

```bash
python -m pip install -r requirements.txt
python eanaly.py /path/to/firmware.elf
```

## 重新打包

在目标操作系统的 Python 环境中执行：

```bash
python -m pip install pyinstaller==6.22.3 -r requirements.txt
python -m PyInstaller --onefile --console --noupx --python-option "X utf8" --name eanaly eanaly.py
```

Windows 生成 `dist/eanaly.exe`，Linux 生成 `dist/eanaly`。Linux 若需要兼容较旧系统，应在预期支持的较旧系统中打包。

## 已完成的验证

- Linux 版已在没有安装 Python 的 Debian 11、Ubuntu 22.04 环境，以及 Ubuntu 26.04 主机中运行验证。
- Windows 版已在未安装 Python 的独立 Wine 10.0 Windows 兼容环境中验证，尚未在原生 Windows 系统实测。
- 核对了导出 CSV 与原脚本一致，并验证了指定文件、指定目录、自动搜索、中文及空格路径、多文件提示和 Windows 启动脚本。
