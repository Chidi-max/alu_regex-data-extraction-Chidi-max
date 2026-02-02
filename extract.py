"""
Regex Data Extraction Program

This program reads raw text and pulls out specific types of data using
pattern matching (regex). It also checks for bad or unsafe input before
processing. We assume not all input is trustworthy. Sensitive data such
as emails and credit card numbers is masked in the output.
"""

import re
import json
import sys


def is_input_safe(text):
    """
    Check if the input text looks safe before we process it.
    Rejects things that could harm the program or other systems.

    Security: We do not trust all input. Some text may try to run code,
    steal data, or break other parts of a system. We look for known
    dangerous patterns and refuse to process them.
    """
    bad_patterns = [
        r'<script',           # Script tags can run code in a browser
        r'javascript:',       # JavaScript in links can run unwanted code
        r'on\w+\s*=',         # Event handlers like onclick= can run code
        r';\s*drop\s+table',  # SQL injection can delete or change database
        r'\x00',              # Null bytes can confuse some systems
        r'{{.*}}',            # Template injection can run server code
    ]
    lower_text = text.lower()
    for pattern in bad_patterns:
        if re.search(pattern, lower_text, re.IGNORECASE | re.DOTALL):
            return False
    return True


def mask_email(email):
    """Hide most of the email so we do not expose it in full."""
    if '@' in email and len(email) > 5:
        local, domain = email.rsplit('@', 1)
        if len(local) > 2:
            return local[:2] + '***@' + domain
        return '***@' + domain
    return '***'


def mask_credit_card(number):
    """Show only the last 4 digits of the card number."""
    digits = re.sub(r'\D', '', number)
    if len(digits) >= 4:
        return '****' + digits[-4:]
    return '****'


# Regex patterns for each data type.
# Each pattern tells the program what to look for in the text.

# Email: local part (letters, numbers, dots, plus) at domain dot extension.
# Word boundary \b stops us from matching in the middle of other text.
EMAIL_PATTERN = re.compile(
    r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b'
)

# URL: http or https, then domain and path. Stops at spaces and unsafe chars.
URL_PATTERN = re.compile(
    r'https?://[^\s<>"{}|\\^`\[\]]+',
    re.IGNORECASE
)

# Phone: 3 digits, 3 digits, 4 digits. Optional parens, dots, dashes, spaces.
# Handles (123) 456-7890, 123-456-7890, 123.456.7890, 123 456 7890.
PHONE_PATTERN = re.compile(
    r'\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b'
)

# Credit card: 16 digits in groups of 4. Spaces or hyphens between groups.
# Security: We mask the full number in output, show only last 4 digits.
CARD_PATTERN = re.compile(
    r'\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b'
)

# Time 24-hour: hour 00-23, colon, minute 00-59. Like 14:30 or 09:15.
TIME_24_PATTERN = re.compile(
    r'\b(?:[01]?\d|2[0-3]):[0-5]\d\b'
)
# Time 12-hour: hour 1-12, colon, minute, then AM or PM. Like 2:30 PM.
TIME_12_PATTERN = re.compile(
    r'\b(?:1[0-2]|0?[1-9]):[0-5]\d\s*(?:AM|PM|am|pm)\b'
)

# HTML tags: open bracket, tag name, any attributes, close bracket.
# Matches <p>, <div class="x">, <img src="x" alt="y"> and similar.
HTML_PATTERN = re.compile(
    r'<[a-zA-Z][^>]*>'
)

# Hashtags: hash symbol then letters and numbers. No spaces allowed.
HASHTAG_PATTERN = re.compile(
    r'#\w+'
)

# Currency: dollar sign, optional space, digits with commas, optional cents.
# Handles $19.99, $1,234.56, $100 (no decimals).
CURRENCY_PATTERN = re.compile(
    r'\$\s*(?:\d{1,3}(?:,\d{3})*|\d+)(?:\.\d{2})?'
)


def extract_all(text):
    """
    Go through the text and find all the data types we support.
    Returns a dictionary with each type and its matches.
    """
    results = {
        'emails': [],
        'urls': [],
        'phones': [],
        'credit_cards': [],
        'times': [],
        'html_tags': [],
        'hashtags': [],
        'currency_amounts': [],
    }

    for match in EMAIL_PATTERN.finditer(text):
        results['emails'].append(mask_email(match.group()))

    for match in URL_PATTERN.finditer(text):
        results['urls'].append(match.group())

    for match in PHONE_PATTERN.finditer(text):
        results['phones'].append(match.group())

    for match in CARD_PATTERN.finditer(text):
        results['credit_cards'].append(mask_credit_card(match.group()))

    for match in TIME_24_PATTERN.finditer(text):
        results['times'].append(match.group())

    for match in TIME_12_PATTERN.finditer(text):
        results['times'].append(match.group())

    for match in HTML_PATTERN.finditer(text):
        results['html_tags'].append(match.group())

    for match in HASHTAG_PATTERN.finditer(text):
        results['hashtags'].append(match.group())

    for match in CURRENCY_PATTERN.finditer(text):
        results['currency_amounts'].append(match.group())

    return results


def main():
    text = ''

    # Option 1: Read from command line argument (file path)
    if len(sys.argv) > 1:
        filepath = sys.argv[1]
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                text = f.read()
        except FileNotFoundError:
            print(f'File not found: {filepath}')
            return
        except OSError:
            print('Could not read that file.')
            return
    else:
        # Option 2: Prompt user for file path or typed text
        print('Regex Data Extraction Program')
        print('Enter file path to read, or type your text below (blank line to finish):')
        print()

        user_input = input('> ').strip()

        if not user_input:
            print('No input given.')
            return

        if len(user_input) < 200 and ' ' not in user_input:
            try:
                with open(user_input, 'r', encoding='utf-8') as f:
                    text = f.read()
            except FileNotFoundError:
                text = user_input
            except OSError:
                print('Could not read that file.')
                return
        else:
            text = user_input
            print('Type another line or press Enter alone to process:')
            while True:
                line = input()
                if line == '':
                    break
                text += '\n' + line

    if not text.strip():
        print('No text to process.')
        return

    if not is_input_safe(text):
        print('Input rejected. It may contain unsafe content.')
        return

    results = extract_all(text)

    # Print results in a readable way
    print()
    print('--- Extracted Data ---')
    print()
    print(json.dumps(results, indent=2))

    # Also show a short summary
    print()
    print('--- Summary ---')
    for key, values in results.items():
        label = key.replace('_', ' ').title()
        print(f'{label}: {len(values)} found')


if __name__ == '__main__':
    main()
