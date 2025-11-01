from flask import Flask, render_template, request, send_file
import os
import numpy as np # Diperlukan untuk Hill Cipher

app = Flask(__name__)

# --- Setup Folder Output ---
if not os.path.exists('output'):
    os.makedirs('output')

# =======================================================
# BAGIAN 1: FUNGSI 5 CIPHER & DEKRIPSI
# =======================================================

# 1. CAESAR CIPHER
def caesar_encrypt(text, shift):
    result = ""
    for char in text:
        if char.isalpha():
            base = ord('A') if char.isupper() else ord('a')
            # Enkripsi: E(x) = (x + shift) mod 26
            result += chr((ord(char) - base + shift) % 26 + base)
        else:
            result += char
    return result

def caesar_decrypt(text, shift):
    return caesar_encrypt(text, -shift)

# 2. VIGENÈRE CIPHER
def vigenere_encrypt(plain, key):
    key = key.upper()
    result = ""
    for i, char in enumerate(plain.upper()):
        if char.isalpha():
            shift = ord(key[i % len(key)]) - 65
            result += chr((ord(char) - 65 + shift) % 26 + 65)
        else:
            result += char
    return result

def vigenere_decrypt(cipher, key):
    key = key.upper()
    result = ""
    for i, char in enumerate(cipher.upper()):
        if char.isalpha():
            shift = ord(key[i % len(key)]) - 65
            result += chr((ord(char) - 65 - shift) % 26 + 65)
        else:
            result += char
    return result

# 3. AFFINE CIPHER UTILITY
def mod_inverse(a, m):
    """Mencari invers modular a^-1 mod m"""
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    return None

# 3. AFFINE CIPHER
def affine_encrypt(text, a, b):
    if mod_inverse(a, 26) is None:
        return "ERROR: 'a' harus relatif prima dengan 26."
    result = ""
    for char in text.upper():
        if char.isalpha():
            P = ord(char) - 65
            C = (a * P + b) % 26
            result += chr(C + 65)
        else:
            result += char
    return result

def affine_decrypt(text, a, b):
    a_inv = mod_inverse(a, 26)
    if a_inv is None:
        return "ERROR: 'a' harus relatif prima dengan 26."
    
    result = ""
    for char in text.upper():
        if char.isalpha():
            C = ord(char) - 65
            # Rumus Dekripsi: P = a^-1(C - b) mod 26
            P = (a_inv * (C - b)) % 26
            result += chr(P + 65)
        else:
            result += char
    return result

# 4. PLAYFAIR CIPHER (Hanya Matriks Kunci untuk Demo UI)
def generate_table(key):
    """Membuat matriks Playfair 5x5"""
    alphabet = 'ABCDEFGHIKLMNOPQRSTUVWXYZ'
    key = key.upper().replace('J', 'I') 
    table = ""
    for c in key + alphabet:
        if c not in table:
            table += c
    # Kembalikan sebagai list of strings 5x5
    return [table[i:i+5] for i in range(0, 25, 5)]

# 5. HILL CIPHER (2x2)
def hill_encrypt(text, key_list):
    """Mengimplementasikan Hill Cipher 2x2 (membutuhkan numpy)"""
    try:
        text = text.upper().replace(' ', '')
        n = int(len(key_list)**0.5) 
        
        # Padding jika panjang teks ganjil
        if len(text) % n != 0:
            text += 'X'

        key_matrix = np.array(key_list).reshape(n, n)
        result = ""
        
        for i in range(0, len(text), n):
            block = [ord(c) - 65 for c in text[i:i+n]]
            # Rumus Enkripsi: C = K * P (mod 26)
            cipher_vector = np.dot(key_matrix, block) % 26
            result += "".join(chr(int(c) + 65) for c in cipher_vector) # Menggunakan int() karena numpy.int64
        return result
    except ValueError:
        return "ERROR: Kunci Hill harus berupa list angka dengan panjang kuadrat (cth: 4 untuk 2x2)."
    except Exception:
        return "ERROR: Hill Cipher mengalami masalah (mungkin matriks kunci tidak valid atau numpy hilang)."

# =======================================================
# BAGIAN 2: FUNGSI UNTUK MENDAPATKAN KODE DAN PENJELASAN
# =======================================================

def get_cipher_details(cipher_type, operation):
    """Mengembalikan kode fungsi Python dan penjelasan rinci."""
    
    details = {}

    # --- Detail Caesar ---
    details['caesar'] = {
        'code': """
def caesar_encrypt(text, shift):
    result = ""
    for char in text:
        if char.isalpha():
            # Tentukan basis (A=65 untuk kapital, a=97 untuk kecil)
            base = ord('A') if char.isupper() else ord('a')
            
            # Operasi: Geser posisi huruf, lalu modulo 26
            # Rumus: E(x) = (x + shift) mod 26
            new_pos = (ord(char) - base + shift) % 26
            result += chr(new_pos + base)
        else:
            result += char
    return result
""",
        'explanation': "Cipher substitusi monoalfabetik. Setiap huruf digeser sejauh 'shift' tetap menggunakan aritmatika modulo 26 ($$C = (P + K) \pmod{26}$$). Fungsi ini menangani huruf besar dan huruf kecil. Untuk dekripsi, shift dilakukan ke arah sebaliknya.",
    }

    # --- Detail Vigenère ---
    details['vigenere'] = {
        'code': """
def vigenere_encrypt(plain, key):
    key = key.upper()
    result = ""
    for i, char in enumerate(plain.upper()):
        if char.isalpha():
            # Kunci diulang (keystream) berdasarkan indeks: key[i % len(key)]
            shift = ord(key[i % len(key)]) - 65
            
            # Rumus Enkripsi: C = (P + K) mod 26
            new_pos = (ord(char) - 65 + shift) % 26
            result += chr(new_pos + 65)
        else:
            result += char
    return result
""",
        'explanation': "Cipher polialfabetik. Menggunakan kata kunci yang diulang-ulang (`key[i % len(key)]`) untuk menghasilkan pergeseran yang berbeda pada setiap huruf. Enkripsi menggunakan rumus: $$C = (P + K) \pmod{26}$$ di mana $P$ adalah nilai plaintext dan $K$ adalah nilai huruf kunci.",
    }
    
    # --- Detail Affine ---
    details['affine'] = {
        'code': """
def affine_encrypt(text, a, b):
    # Pastikan gcd(a, 26) = 1 (relatif prima)
    # ...
    for char in text.upper():
        if char.isalpha():
            P = ord(char) - 65 # P = 0-25
            
            # Rumus Enkripsi: C = (aP + b) mod 26
            C = (a * P + b) % 26
            result += chr(C + 65)
        # ...
    return result
""",
        'explanation': "Cipher substitusi yang menggunakan kombinasi linier. Kunci ($a, b$) digunakan dalam rumus $$C = (aP + b) \pmod{26}$$. Agar dekripsi dapat dilakukan, $a$ harus relatif prima dengan 26. Dekripsi menggunakan invers modular ($a^{-1}$) dalam rumus $$P = a^{-1}(C - b) \pmod{26}$$.",
    }
    
    # --- Detail Playfair ---
    details['playfair'] = {
        'code': """
def generate_table(key):
    # Alphabet tanpa 'J' (atau 'I'/'J' disatukan)
    alphabet = 'ABCDEFGHIKLMNOPQRSTUVWXYZ'
    key = key.upper().replace('J', 'I') 
    table_str = ""
    
    # Isi matriks dengan kunci + sisa alfabet unik
    for c in key + alphabet:
        if c not in table_str:
            table_str += c
            
    # Kembalikan sebagai list of strings 5x5
    return [table_str[i:i+5] for i in range(0, 25, 5)]
""",
        'explanation': "Cipher substitusi digraf (berpasangan). Menggunakan matriks kunci 5x5 yang dibuat dari kata kunci (biasanya I dan J disatukan). Proses enkripsi didasarkan pada aturan posisi pasangan huruf di dalam matriks (Square Rule, Rectangle Rule, Row Rule).",
    }

    # --- Detail Hill ---
    details['hill'] = {
        'code': """
def hill_encrypt(text, key_list):
    # ...
    n = int(len(key_list)**0.5) # Ukuran blok n
    key_matrix = np.array(key_list).reshape(n, n)
    
    for i in range(0, len(text), n):
        # Plaintext diubah menjadi vektor P
        block = [ord(c) - 65 for c in text[i:i+n]]
        
        # Rumus Enkripsi: C = K * P (mod 26)
        cipher_vector = np.dot(key_matrix, block) % 26
        
        result += "".join(chr(int(c) + 65) for c in cipher_vector)
    return result
""",
        'explanation': "Cipher substitusi poligram (blok) yang menggunakan **aljabar linier**. Teks dibagi menjadi blok $n$, diubah menjadi vektor ($P$), dan dienkripsi dengan perkalian matriks kunci ($K$): $$C = K \cdot P \pmod{26}$$. Kunci Hill harus berupa matriks yang invertibel.",
    }


    if cipher_type in details:
        # Tambahkan operasi ke judul secara dinamis (kecuali Playfair/Hill yang hanya ada enkripsi untuk demo)
        op_title = f" ({'Enkripsi' if operation == 'encrypt' else 'Dekripsi'})" if cipher_type in ['caesar', 'vigenere', 'affine'] else ""
        
        detail = details[cipher_type]
        detail['title'] = f"Kode Fungsi {cipher_type.title()} Cipher{op_title}"
        return detail
    return None

# =======================================================
# BAGIAN 3: ROUTING FLASK
# =======================================================

@app.route('/', methods=['GET', 'POST'])
def index():
    output_text = None
    file_download_link = None
    cipher_details = None
    
    # Laporan Kelemahan sesuai Halaman 14
    kelemahan_laporan = {
        'caesar': "Mudah dipecahkan dengan brute force karena hanya 25 kemungkinan kunci.",
        'vigenere': "Lebih kuat, tapi rentan terhadap analisis frekuensi jika kuncinya pendek atau berulang.",
        'affine': "Masih mudah dipecahkan karena bersifat linear sederhana.",
        'playfair': "Rentan terhadap analisis frekuensi digraf (pasangan huruf).",
        'hill': "Hanya dapat digunakan jika matriks kunci invertibel, rentan terhadap known-plaintext attack."
    }
    
    if request.method == 'POST':
        try:
            text = request.form['text_input']
            cipher_type = request.form['cipher_type']
            operation = request.form['operation']
            key_input = request.form['key_input']
            
            # 1. Eksekusi Cipher
            if cipher_type == 'caesar':
                shift = int(key_input)
                output_text = caesar_encrypt(text, shift) if operation == 'encrypt' else caesar_decrypt(text, shift)
            elif cipher_type == 'vigenere':
                output_text = vigenere_encrypt(text, key_input) if operation == 'encrypt' else vigenere_decrypt(text, key_input)
            elif cipher_type == 'affine':
                a, b = map(int, key_input.split(','))
                output_text = affine_encrypt(text, a, b) if operation == 'encrypt' else affine_decrypt(text, a, b)
            elif cipher_type == 'playfair':
                table = generate_table(key_input)
                output_text = "Playfair Matrix (5x5):\n" + "\n".join(table)
            elif cipher_type == 'hill':
                key_list = list(map(int, key_input.split(',')))
                output_text = hill_encrypt(text, key_list)
            else:
                output_text = "Cipher tidak valid."
            
            # 2. Dapatkan Detail Kode & Penjelasan
            cipher_details = get_cipher_details(cipher_type, operation)
            
            # 3. Simpan Hasil ke File .txt
            filename = f"{cipher_type}_{operation}.txt"
            filepath = f"output/{filename}"
            
            with open(filepath, 'w') as f:
                f.write(f"Cipher: {cipher_type}\nOperation: {operation}\nKey: {key_input}\n")
                f.write("-" * 20 + "\n")
                f.write(f"Input: {text}\n")
                f.write(f"Output: {output_text}\n")
                
            file_download_link = filename
                
        except ValueError:
            output_text = "ERROR: Kesalahan format kunci. Caesar/Affine/Hill memerlukan angka, pastikan format koma (cth: 5,8)."
        except Exception as e:
            output_text = f"Terjadi Kesalahan Umum: {e}"

    return render_template('index.html', 
                           output_text=output_text, 
                           file_download_link=file_download_link,
                           kelemahan_laporan=kelemahan_laporan,
                           cipher_details=cipher_details)

@app.route('/download/<filename>')
def download_file(filename):
    """Routing untuk mengunduh file hasil"""
    return send_file(f'output/{filename}', as_attachment=True)

if __name__ == '__main__':
    app.run(debug=True)
