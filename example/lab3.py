import tkinter as tk
from tkinter import filedialog, messagebox

BYTE_SIZE = 4

# ================= МАТЕМАТИКА =================

def is_prime(n):
    if n < 2:
        return False
    for i in range(2, int(n ** 0.5) + 1):
        if n % i == 0:
            return False
    return True


def extended_gcd(a, b):
    if b == 0:
        return a, 1, 0
    gcd, x1, y1 = extended_gcd(b, a % b)
    x = y1
    y = x1 - (a // b) * y1
    return gcd, x, y


def mod_exp(base, exp, mod):
    result = 1
    base %= mod
    while exp > 0:
        if exp % 2:
            result = (result * base) % mod
        base = (base * base) % mod
        exp //= 2
    return result


# ================= ШИФРОВАНИЕ =================

def encrypt_byte(m, b, n):
    return (m * (m + b)) % n


def decrypt_block(c, p, q, b):
    n = p * q
    
    D = (b * b + 4 * c) % n
    
    mp = pow(D, (p + 1) // 4, p)
    mq = pow(D, (q + 1) // 4, q)
    
    _, yp, yq = extended_gcd(p, q)
    
    r1 = (mp * q * yq + mq * p * yp) % n
    r2 = (n - r1) % n
    r3 = (mp * q * yq - mq * p * yp) % n
    r4 = (n - r3) % n
    
    inv_2 = pow(2, -1, n) 
    
    for r in [r1, r2, r3, r4]:
        m = ((r - b) * inv_2) % n 
        if 0 <= m < 256:
            return m
    
    return 0


# ================= GUI =================

class RabinApp:

    def __init__(self, root):
        self.root = root
        self.root.title("Шифр Рабина")
        self.root.geometry("500x450")

        self.file_data = None
        self.result_data = None 

        tk.Button(root, text="Загрузить файл", command=self.load_file).pack(pady=5)

        tk.Label(root, text="p:").pack()
        self.p_entry = tk.Entry(root)
        self.p_entry.pack()

        tk.Label(root, text="q:").pack()
        self.q_entry = tk.Entry(root)
        self.q_entry.pack()

        tk.Label(root, text="b:").pack()
        self.b_entry = tk.Entry(root)
        self.b_entry.pack()

        self.n_label = tk.Label(root, text="n = ?")
        self.n_label.pack(pady=5)

        btn_frame = tk.Frame(root)
        btn_frame.pack(pady=5)
        
        tk.Button(btn_frame, text="Шифровать", command=self.encrypt).pack(side="left", padx=5)
        tk.Button(btn_frame, text="Дешифровать", command=self.decrypt).pack(side="left", padx=5)
        tk.Button(btn_frame, text="Сохранить результат", command=self.save_file).pack(side="left", padx=5)

        tk.Label(root, text="Результат (числа):").pack()
        self.output_text = tk.Text(root, height=12)
        self.output_text.pack(fill="both", padx=10)

    # ===== Проверка параметров =====
    def get_params(self):
        try:
            p = int(self.p_entry.get())
            q = int(self.q_entry.get())
            b = int(self.b_entry.get())
        except:
            messagebox.showerror("Ошибка", "Введите числа")
            return None

        if not is_prime(p) or not is_prime(q):
            messagebox.showerror("Ошибка", "p и q должны быть простыми")
            return None

        if p % 4 != 3 or q % 4 != 3:
            messagebox.showerror("Ошибка", "p и q ≡ 3 mod 4")
            return None

        n = p * q

        if b <= 0 or b >= n:
            messagebox.showerror("Ошибка", "0 < b < n")
            return None

        if n <= 256:
            messagebox.showerror("Ошибка", "n должно быть > 256")
            return None

        # вывод n
        self.n_label.config(text=f"n = {n}")

        return p, q, b, n

    # ===== Загрузка =====
    def load_file(self):
        path = filedialog.askopenfilename()
        if path:
            with open(path, "rb") as f:
                self.file_data = f.read()
            messagebox.showinfo("Успех", "Файл загружен")

    # ===== Шифрование =====
    def encrypt(self):
        if self.file_data is None:
            messagebox.showerror("Ошибка", "Загрузите файл")
            return

        params = self.get_params()
        if not params:
            return

        p, q, b, n = params

        encrypted = []
        for byte in self.file_data:
            encrypted.append(encrypt_byte(byte, b, n))

        self.result_data = encrypted

        self.output_text.delete(1.0, tk.END)
        self.output_text.insert(tk.END, ' '.join(map(str, encrypted[:200])))

    # ===== Дешифрование =====
    def decrypt(self):
        if self.file_data is None:
            messagebox.showerror("Ошибка", "Сначала загрузите файл")
            return

        params = self.get_params()
        if not params:
            return

        p, q, b, n = params

        decrypted = []

        data = self.file_data

        for i in range(0, len(data), BYTE_SIZE):
            block = data[i:i + BYTE_SIZE]

            if len(block) < BYTE_SIZE:
                break

            c = int.from_bytes(block, byteorder='little')
            m = decrypt_block(c, p, q, b)
            decrypted.append(m)

        self.result_data = decrypted

        self.output_text.delete(1.0, tk.END)
        self.output_text.insert(tk.END, ' '.join(map(str, decrypted[:200])))

    # ===== Сохранение =====
    def save_file(self):
        if self.result_data is None:
            messagebox.showerror("Ошибка", "Нет результата")
            return

        save_path = filedialog.asksaveasfilename()
        if not save_path:
            return

        if isinstance(self.result_data[0], int) and max(self.result_data) > 255:
            with open(save_path, "wb") as f:
                for num in self.result_data:
                    f.write(num.to_bytes(BYTE_SIZE, byteorder='little'))
        else:
            with open(save_path, "wb") as f:
                f.write(bytearray(self.result_data))

        messagebox.showinfo("Успех", "Файл сохранён")


# ================= ЗАПУСК =================

if __name__ == "__main__":
    root = tk.Tk()
    app = RabinApp(root)
    root.mainloop()