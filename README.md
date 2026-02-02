# Regex Data Extraction

A Python program that reads raw text and extracts specific types of data using pattern matching. It checks for unsafe input before processing and protects sensitive data in the output.

## What It Does

1. Finds and extracts: emails, URLs, phone numbers, credit card numbers, times, HTML tags, hashtags, and currency amounts
2. Checks input for unsafe or harmful content before processing
3. Handles different ways data can appear (spaces, punctuation, mixed formats)
4. Masks sensitive data (emails and credit cards) in the output

## How to Run

### Option 1: Use a sample file

```
python extract.py sample_input.txt
```

### Option 2: Run and type a file path

```
python extract.py
```

Then enter the path to your text file when prompted.

### Option 3: Run and type text directly

```
python extract.py
```

Then type or paste your text. Press Enter on an empty line when done.

## Sample Output

Run the program on sample_input.txt to see extracted data in JSON format. See SAMPLE_OUTPUT.txt for an example of the output.

## Security

The program does not trust all input. Before processing, it checks for:

- Script tags (can run code in a browser)
- JavaScript in links
- Event handlers like onclick (can run code)
- SQL injection style text (can harm databases)
- Null bytes and template injection patterns

If unsafe content is found, the program rejects the input and prints: "Input rejected. It may contain unsafe content."

To test this, run:

```
python extract.py sample_unsafe_input.txt
```

The program also masks sensitive data in the output:
- Emails: only the first 2 characters of the local part plus the domain are shown
- Credit cards: only the last 4 digits are shown

## Requirements

- Python 3.6 or newer
- No extra packages needed (uses only built-in modules)

## Files

- extract.py - Main program
- sample_input.txt - Example text with many data types and format variations
- sample_input_2.txt - Another example that looks like a support ticket
- sample_unsafe_input.txt - Example of input that gets rejected (contains script tag)
- SAMPLE_OUTPUT.txt - Example of the program output
- README.md - This file
