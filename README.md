\# C++ Antivirus \& Sandbox Simulator (`cpp-av-sandbox`)



An educational C++ project demonstrating Object-Oriented Programming (OOP) and C++ templates through two separate executables that share a common header:



\- \*\*Virus Simulator (`virus.exe`):\*\* Creates a harmless `sandbox/` folder containing a clean file (`notes.txt`) and a simulated test file (`sample\_test.sim`) marked with `EDU\_TEST\_SIGNATURE\_2026`.

\- \*\*Antivirus Scanner (`antivirus.exe`):\*\* Scans `sandbox/` using polymorphic scan strategies (`SignatureScanner` and `ExtensionScanner` inheriting from `ScanStrategy`), template helpers (`matchesAnyRule` and `ScanFinding<T>`), and moves flagged files into `quarantine/`.



\## Project Structure



\- `include/scanner.hpp` — Shared OOP classes, templates, sandbox simulator, and antivirus engine.

\- `src/virus.cpp` — Entry point for the harmless sandbox marker simulator.

\- `src/antivirus.cpp` — Entry point for scanning and quarantining flagged sandbox files.

\- `.gitignore` — Excludes generated `sandbox/`, `quarantine/`, and compiled binaries (`\*.exe`, `\*.o`).



\## Build and Run (C++17)



```bash

g++ -std=c++17 -Wall -Wextra -Iinclude src/virus.cpp -o virus.exe

g++ -std=c++17 -Wall -Wextra -Iinclude src/antivirus.cpp -o antivirus.exe

./virus.exe

./antivirus.exe

