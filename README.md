# Zero-In
A web application with four cybersecurity tools like URL analyzer, log analyzer, file hasher, password checker, and an encoder-decoder.

The project was developed to strengthen practical knowledge of Python programming, cybersecurity fundamentals, and Streamlit application development.

## Features

### 1. URL Analyser
- Examines the structure of a URL.
- Extracts information such as the protocol, domain, path, and query parameters.
- Helps understand the different components of web addresses.

### 2. Encoding and Decoding
- Supports Base64 encoding and decoding.
- Supports hexadecimal encoding and decoding.
- Supports binary encoding and decoding.
- Demonstrates how data can be represented in different formats.

### 3. File Hash Generator
- Generates SHA-256 hashes for files.
- Demonstrates cryptographic hashing.
- Uses hashing to understand file integrity verification.

### 4. Password Strength Checker
- Evaluates password characteristics using predefined rules.
- Provides a basic strength estimate.
- Demonstrates the importance of password complexity.

### 5. Log Analyser
- Examines log data for predefined suspicious patterns.
- Identifies entries that match selected detection rules.
- Introduces basic log analysis and defensive security concepts.

## Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core programming language |
| Streamlit | Interactive web interface |
| Regex | Pattern matching and text analysis |
| Hashlib | Cryptographic hashing |
| Base64 | Encoding and decoding |
| urllib.parse | URL parsing |
| Unittest | Automated testing |

## Project Structure

```text
zero_in/
│
├── modules/
│   ├── encoding.py
│   ├── file_hash.py
│   ├── log_analyser.py
│   ├── password_checker.py
│   └── url_analyser.py
│
├── tests/
│   ├── test_encoding.py
│   ├── test_file_hash.py
│   ├── test_log_analyser.py
│   ├── test_password_checker.py
│   └── test_url_analyser.py
├── app.py
├── requirements.txt
├── README.md
└── .gitignore
```

## Installation and Setup

### Prerequisites
- Python installed on your computer.
- Git (optional, for cloning the repository).

### 1. Clone the repository

```bash
git clone <https://github.com/Akshini-PM/Zero-In.git>
```

Alternatively, download the repository as a ZIP file and extract it.

### 2. Navigate to the project directory

```bash
cd zero_in
```

### 3. Create a virtual environment

```bash
python -m venv venv
```

### 4. Activate the virtual environment

**Windows:**
```powershell
.\venv\Scripts\Activate.ps1
```

**Linux/macOS:**
```bash
source venv/bin/activate
```

### 5. Install dependencies

```bash
pip install -r requirements.txt
```

### 6. Run the application

```bash
streamlit run app.py
```

The application should open in your default browser.

## Running Tests

Zero In includes unit tests to verify the functionality of its individual modules.

Run the complete test suite from the project root:

```bash
python -m unittest discover -s tests -v
```

## Concepts Learned

This project explores several important programming and cybersecurity concepts:

- Python modules, functions, and imports.
- Virtual environments and dependency management.
- Regular expressions and pattern matching.
- URL parsing and web address structures.
- Data encoding and decoding.
- Cryptographic hashing and file integrity.
- Basic password security principles.
- Log analysis and pattern detection.
- Unit testing and modular code organisation.
- Building interactive applications with Streamlit.

## Future Improvements

Potential improvements include:

- More advanced URL risk indicators.
- Additional hashing algorithms.
- More comprehensive log analysis rules.
- Improved password evaluation criteria.
- Exportable analysis summaries.
- A redesigned and more intuitive user interface.
- Additional automated tests.

## Limitations

Zero In is an educational toolkit, not a professional security auditing platform.

Its URL and log analysis features rely on predefined checks and patterns. The password checker provides an estimate rather than a complete security assessment. Results should not be treated as proof that a URL, file, or password is safe.

## Disclaimer

Zero In is developed strictly for educational and defensive cybersecurity learning purposes. It is intended to demonstrate fundamental security concepts and encourage responsible use of technology.
