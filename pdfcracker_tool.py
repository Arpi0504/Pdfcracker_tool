import argparse
import itertools
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from tqdm import tqdm
from pikepdf import Pdf, PasswordError

def setup_arguments():
    parser = argparse.ArgumentParser(description='PDF Password Cracker Tool')
    parser.add_argument('pdf_file', help='Path to the password-protected PDF file')
    parser.add_argument('-w', '--wordlist', help='Path to the wordlist file')
    parser.add_argument('-t', '--threads', type=int, default=4, 
                       help='Number of threads to use (default: 4)')
    parser.add_argument('-min', '--min_length', type=int, default=1,
                       help='Minimum password length for brute-force (default: 1)')
    parser.add_argument('-max', '--max_length', type=int, default=8,
                       help='Maximum password length for brute-force (default: 8)')
    parser.add_argument('-c', '--charset', default='abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789',
                       help='Character set for brute-force (default: alphanumeric)')
    return parser.parse_args()

def dictionary_attack(pdf_path, wordlist_path, max_workers=4):
    # Check if files exist
    if not os.path.isfile(pdf_path):
        raise FileNotFoundError(f"PDF file {pdf_path} not found")
    if not os.path.isfile(wordlist_path):
        raise FileNotFoundError(f"Wordlist file {wordlist_path} not found")
    
    # Count number of passwords in wordlist for progress bar
    with open(wordlist_path, 'r', encoding='utf-8', errors='ignore') as f:
        total_passwords = sum(1 for _ in f)
    
    # Try passwords from wordlist
    with open(wordlist_path, 'r', encoding='utf-8', errors='ignore') as f:
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {}
            
            # Submit all passwords as tasks
            for password in f:
                password = password.strip()
                future = executor.submit(try_password, pdf_path, password)
                futures[future] = password
            
            # Process results as they complete
            for future in tqdm(as_completed(futures), total=total_passwords, desc="Testing passwords"):
                password = futures[future]
                try:
                    result = future.result()
                    if result:
                        return password
                except Exception as e:
                    continue
    
    return None

def brute_force_attack(pdf_path, charset, min_length, max_length, max_workers=4):
    if not os.path.isfile(pdf_path):
        raise FileNotFoundError(f"PDF file {pdf_path} not found")
    
    # Generate all possible password combinations
    total_combinations = sum(len(charset) ** length for length in range(min_length, max_length + 1))
    
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {}
        
        # Submit passwords for all possible lengths
        for length in range(min_length, max_length + 1):
            for password_chars in itertools.product(charset, repeat=length):
                password = ''.join(password_chars)
                future = executor.submit(try_password, pdf_path, password)
                futures[future] = password
        
        # Process results
        for future in tqdm(as_completed(futures), total=total_combinations, desc="Brute-forcing"):
            password = futures[future]
            try:
                result = future.result()
                if result:
                    return password
            except Exception as e:
                continue
    
    return None

def try_password(pdf_path, password):
    try:
        with Pdf.open(pdf_path, password=password) as pdf:
            # If we get here, the password worked
            return True
    except PasswordError:
        # Password failed
        return False
    except Exception as e:
        # Other errors (e.g., file not found, corrupted PDF)
        raise e

def main():
    args = setup_arguments()
    
    print("[+] PDF Cracker Tool by Inlighn Tech")
    print(f"[+] Target PDF: {args.pdf_file}")
    
    try:
        if args.wordlist:
            print(f"[+] Using dictionary attack with wordlist: {args.wordlist}")
            print(f"[+] Using {args.threads} threads")
            password = dictionary_attack(args.pdf_file, args.wordlist, args.threads)
        else:
            print(f"[+] Using brute-force attack")
            print(f"[+] Character set: {args.charset}")
            print(f"[+] Password length: {args.min_length} to {args.max_length} characters")
            print(f"[+] Using {args.threads} threads")
            password = brute_force_attack(
                args.pdf_file, 
                args.charset, 
                args.min_length, 
                args.max_length, 
                args.threads
            )
        
        if password:
            print(f"\n[+] Password found: {password}")
        else:
            print("\n[-] Password not found")
            
    except FileNotFoundError as e:
        print(f"[-] Error: {e}")
    except Exception as e:
        print(f"[-] An error occurred: {e}")

if __name__ == "__main__":
    main()