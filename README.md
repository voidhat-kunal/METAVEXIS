# 🔍 METAVEXIS
### Advanced Metadata Analysis & Digital Forensics Tool

<p align="center">
  **Inspect. Analyze. Understand.**
</p>


---

## 📌 Overview

**METAVEXIS** is a desktop-based metadata analysis and digital forensics application developed to help users inspect, understand, and manage metadata associated with digital files.

It provides a centralized graphical environment for metadata-related operations, making digital file inspection more accessible, organized, and efficient.

Built with Python, METAVEXIS aims to bring useful forensic capabilities into a single, user-friendly application.

## ✨ Core Capabilities

- **Metadata Inspection** — Examine available metadata from supported digital files.
- **Digital File Analysis** — Inspect file properties and technical information.
- **Image Analysis** — Explore image-related metadata.
- **Video Analysis** — Inspect available video metadata.
- **Folder Analysis** — Analyze supported files within selected folders.
- **Metadata Management** — Access supported metadata removal operations.
- **Report Generation** — Export analysis results in supported report formats.
- **Graphical Interface** — Work through a centralized desktop interface.

*Note: Available functionality depends on the current application implementation and supported file formats.*

## 🖥️ Application Preview

<p align="center">
  <i>Add genuine screenshots of the METAVEXIS application here.</i>
</p>

<!-- Replace these placeholders with your actual screenshots.

<p align="center">
  <img src="assets/screenshots/dashboard.png" width="85%">
</p>

-->

## ⚙️ Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core application development |
| Tkinter / GUI framework | Desktop interface (if applicable) |
| JSON / CSV / HTML | Structured data and report handling |
| SQLite | Local data handling (if applicable) |
| PyInstaller | Windows executable packaging |

## 📥 Installation

### Option 1 — Download the Windows Executable

1. Visit the repository.
2. Download `MetaVexis.exe`.
3. Run the executable on Windows.

**Repository:** https://github.com/voidhat-kunal/METAVEXIS

### Option 2 — Run from Source

**Requirements**
- Python installed on your system.
- Git installed (optional, for cloning).

Clone the repository:

```bash
git clone https://github.com/voidhat-kunal/METAVEXIS.git
```

Navigate into the project directory:

```bash
cd METAVEXIS
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

Run the application:

```bash
python METAVEXIS.py
```

## 🏗️ Build Windows Executable

You can package the application using PyInstaller:

```bash
python -m pip install pyinstaller
```

```bash
pyinstaller --clean --noconfirm --onefile --windowed --name METAVEXIS --icon=MetaSleuth_First_Design.ico METAVEXIS.py
```

The generated executable will be available inside:

```text
dist/METAVEXIS.exe
```

## 🔐 Security & Privacy

METAVEXIS is intended for legitimate metadata inspection and digital forensic workflows.

- Analyze files you own or are authorized to examine.
- Preserve original evidence when conducting forensic investigations.
- Verify exported reports before sharing them.
- Do not use metadata removal features to conceal unauthorized activity.

For security-related concerns, please refer to [SECURITY.md](SECURITY.md).

## 🗺️ Project Roadmap

- [x] Initial desktop application
- [x] Windows executable packaging
- [x] Application icon
- [ ] Expanded file-format support
- [ ] Improved forensic reporting
- [ ] Additional metadata analysis capabilities
- [ ] Performance and usability improvements

*Roadmap items may change as development progresses.*

## 🤝 Contributing

Contributions, suggestions, and bug reports are welcome.

1. Fork this repository.
2. Create a feature branch.
3. Make your changes.
4. Submit a pull request.

Please follow the project's contribution guidelines.

## ⚠️ Disclaimer

METAVEXIS is provided for educational, research, and legitimate digital forensic purposes. Users are responsible for ensuring that their use of the application complies with applicable laws and regulations.

## 📄 License

This project is distributed under the **MIT License**. See the [LICENSE](LICENSE) file for details.

## 👨‍💻 Developer

**Kunal Sikdar**

Cybersecurity Enthusiast | Digital Forensics | Python Developer

- GitHub: https://github.com/voidhat-kunal
- Project Repository: https://github.com/voidhat-kunal/METAVEXIS

---

<p align="center">
  **METAVEXIS**
  <br>
  <i>Making Metadata Analysis More Accessible.</i>
</p>
