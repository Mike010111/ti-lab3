#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Криптосистема Рабина с графическим интерфейсом (tkinter).
Шифрование/дешифрование файлов побайтово.
Результат выводится в текстовое поле. Сохранение результата – по отдельной кнопке.
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
import math
import os

# ------------------------------------------------------------
# Вспомогательные математические функции
# ------------------------------------------------------------

def fast_pow_mod(base: int, exp: int, mod: int) -> int:
    """Быстрое возведение в степень по модулю."""
    result = 1 % mod
    base %= mod
    while exp > 0:
        if exp & 1:
            result = (result * base) % mod
        base = (base * base) % mod
        exp >>= 1
    return result


def extended_gcd(a: int, b: int):
    """Расширенный алгоритм Евклида."""
    if b == 0:
        return a, 1, 0
    g, x1, y1 = extended_gcd(b, a % b)
    x = y1
    y = x1 - (a // b) * y1
    return g, x, y


def modinv(a: int, m: int) -> int:
    """Обратный элемент по модулю m."""
    g, x, _ = extended_gcd(a, m)
    if g != 1:
        raise ValueError(f"Нет обратного для {a} mod {m}")
    return x % m


def is_prime(n: int) -> bool:
    """Проверка простоты (для небольших чисел)."""
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False
    limit = int(math.isqrt(n)) + 1
    for i in range(3, limit, 2):
        if n % i == 0:
            return False
    return True


def chinese_remainder_theorem(a1, m1, a2, m2):
    """Решение системы x ≡ a1 (mod m1), x ≡ a2 (mod m2)."""
    inv = modinv(m1, m2)
    t = (a2 - a1) * inv % m2
    x = a1 + m1 * t
    return x % (m1 * m2)


# ------------------------------------------------------------
# Класс криптосистемы Рабина
# ------------------------------------------------------------

class RabinCrypto:
    def __init__(self, p: int, q: int, b: int):
        self.p = p
        self.q = q
        self.b = b
        self.n = p * q
        self._validate_params()
        # Обратное к 2 по модулю n
        self.inv2 = modinv(2, self.n)

    def _validate_params(self):
        if not (is_prime(self.p) and is_prime(self.q)):
            raise ValueError("p и q должны быть простыми числами")
        if self.p == self.q:
            raise ValueError("p и q должны быть различными")
        if self.p % 4 != 3 or self.q % 4 != 3:
            raise ValueError("p и q должны быть ≡ 3 mod 4")
        if not (0 <= self.b < self.n):
            raise ValueError(f"b должно быть в (0, n), где n={self.n}")

    def encrypt_byte(self, m: int) -> int:
        """Шифрование одного байта."""
        if not (0 <= m <= 255):
            raise ValueError(f"Байт вне диапазона: {m}")
        return (m * (m + self.b)) % self.n

    def decrypt_number(self, c: int) -> int:
        """
        Дешифрование одного числа.
        Возвращает исходный байт (0..255).
        """
        # Дискриминант D = b^2 + 4c (mod n)
        D = (self.b * self.b + 4 * c) % self.n

        # Квадратные корни по модулю p и q (p,q ≡ 3 mod 4)
        sqrt_p = fast_pow_mod(D, (self.p + 1) // 4, self.p)
        sqrt_q = fast_pow_mod(D, (self.q + 1) // 4, self.q)

        # Четыре комбинации через CRT
        r1 = chinese_remainder_theorem(sqrt_p, self.p, sqrt_q, self.q)
        r2 = chinese_remainder_theorem(sqrt_p, self.p, (-sqrt_q) % self.q, self.q)
        r3 = (self.n - r1) % self.n
        r4 = (self.n - r2) % self.n

        candidates = []
        for r in (r1, r2, r3, r4):
            m_candidate = ((-self.b + r) * self.inv2) % self.n
            if 0 <= m_candidate <= 255:
                # Проверка: шифрование кандидата должно совпасть с исходным c
                if self.encrypt_byte(m_candidate) == c:
                    candidates.append(m_candidate)

        # Удаляем дубликаты
        candidates = list(set(candidates))
        if len(candidates) == 1:
            return candidates[0]
        elif len(candidates) > 1:
            # На практике при корректных p,q такого не должно быть
            return candidates[0]
        else:
            raise ValueError(f"Не удалось восстановить байт для шифротекста {c}")


# ------------------------------------------------------------
# GUI приложение
# ------------------------------------------------------------

class RabinApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Криптосистема Рабина - шифрование файлов")
        self.root.geometry("800x650")
        self.root.resizable(True, True)

        # Переменные
        self.input_file_path = tk.StringVar()
        self.p_var = tk.StringVar()
        self.q_var = tk.StringVar()
        self.b_var = tk.StringVar()

        # Результат последней операции
        self.last_result_numbers = None   # для шифрования (список int)
        self.last_result_bytes = None     # для дешифрования (bytes)

        self.create_widgets()

    def create_widgets(self):
        # Рамка параметров
        param_frame = ttk.LabelFrame(self.root, text="Параметры ключа (p, q, b)", padding=10)
        param_frame.pack(fill=tk.X, padx=10, pady=5)

        ttk.Label(param_frame, text="p (простое, p ≡ 3 mod 4):").grid(row=0, column=0, sticky=tk.W, padx=5, pady=2)
        ttk.Entry(param_frame, textvariable=self.p_var, width=15).grid(row=0, column=1, padx=5, pady=2)

        ttk.Label(param_frame, text="q (простое, q ≡ 3 mod 4):").grid(row=1, column=0, sticky=tk.W, padx=5, pady=2)
        ttk.Entry(param_frame, textvariable=self.q_var, width=15).grid(row=1, column=1, padx=5, pady=2)

        ttk.Label(param_frame, text="b (0 < b < p*q):").grid(row=2, column=0, sticky=tk.W, padx=5, pady=2)
        ttk.Entry(param_frame, textvariable=self.b_var, width=15).grid(row=2, column=1, padx=5, pady=2)

        # Рамка выбора входного файла
        file_frame = ttk.LabelFrame(self.root, text="Входной файл", padding=10)
        file_frame.pack(fill=tk.X, padx=10, pady=5)

        ttk.Label(file_frame, text="Файл:").grid(row=0, column=0, sticky=tk.W, padx=5, pady=2)
        ttk.Entry(file_frame, textvariable=self.input_file_path, width=60).grid(row=0, column=1, padx=5, pady=2)
        ttk.Button(file_frame, text="Обзор...", command=self.browse_input).grid(row=0, column=2, padx=5, pady=2)

        # Кнопки действий
        action_frame = ttk.Frame(self.root)
        action_frame.pack(fill=tk.X, padx=10, pady=5)
        ttk.Button(action_frame, text="Зашифровать", command=self.encrypt_action).pack(side=tk.LEFT, padx=5)
        ttk.Button(action_frame, text="Расшифровать", command=self.decrypt_action).pack(side=tk.LEFT, padx=5)
        ttk.Button(action_frame, text="Сохранить результат", command=self.save_result).pack(side=tk.LEFT, padx=5)

        # Область вывода результата
        result_frame = ttk.LabelFrame(self.root, text="Результат (числа для шифрования / текст для дешифрования)", padding=10)
        result_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

        self.text_area = scrolledtext.ScrolledText(result_frame, wrap=tk.WORD, height=15)
        self.text_area.pack(fill=tk.BOTH, expand=True)

    def browse_input(self):
        filename = filedialog.askopenfilename(title="Выберите файл")
        if filename:
            self.input_file_path.set(filename)

    def get_crypto_from_input(self):
        """Считывает p, q, b из полей ввода и возвращает объект RabinCrypto."""
        try:
            p = int(self.p_var.get().strip())
            q = int(self.q_var.get().strip())
            b = int(self.b_var.get().strip())
            return RabinCrypto(p, q, b)
        except ValueError as e:
            messagebox.showerror("Ошибка параметров", str(e))
            return None

    def encrypt_action(self):
        crypto = self.get_crypto_from_input()
        if crypto is None:
            return
        input_path = self.input_file_path.get().strip()
        if not input_path:
            messagebox.showerror("Ошибка", "Укажите входной файл")
            return
        if not os.path.exists(input_path):
            messagebox.showerror("Ошибка", "Входной файл не найден")
            return

        try:
            with open(input_path, 'rb') as f:
                plain_bytes = f.read()
            encrypted = [crypto.encrypt_byte(b) for b in plain_bytes]
            self.last_result_numbers = encrypted
            self.last_result_bytes = None

            # Отображаем числа в текстовом поле
            self.display_numbers(encrypted)
            messagebox.showinfo("Успех", "Шифрование выполнено")
        except Exception as e:
            messagebox.showerror("Ошибка шифрования", str(e))

    def decrypt_action(self):
        crypto = self.get_crypto_from_input()
        if crypto is None:
            return
        input_path = self.input_file_path.get().strip()
        if not input_path:
            messagebox.showerror("Ошибка", "Укажите входной файл")
            return
        if not os.path.exists(input_path):
            messagebox.showerror("Ошибка", "Входной файл не найден")
            return

        try:
            # Читаем зашифрованные числа из файла (текстовый, числа через пробел)
            with open(input_path, 'r', encoding='utf-8') as f:
                content = f.read().strip()
                if not content:
                    raise ValueError("Файл пуст")
                encrypted = list(map(int, content.split()))

            decrypted = bytearray()
            for c in encrypted:
                decrypted.append(crypto.decrypt_number(c))

            self.last_result_bytes = bytes(decrypted)
            self.last_result_numbers = None

            # Отображаем расшифрованный результат
            self.display_bytes(decrypted)
            messagebox.showinfo("Успех", "Дешифрование выполнено")
        except Exception as e:
            messagebox.showerror("Ошибка дешифрования", str(e))

    def display_numbers(self, numbers, limit=1000):
        """Отображает список чисел в текстовом поле."""
        self.text_area.delete(1.0, tk.END)
        if len(numbers) <= limit:
            self.text_area.insert(tk.END, ' '.join(str(x) for x in numbers))
        else:
            self.text_area.insert(tk.END, ' '.join(str(x) for x in numbers[:limit]))
            self.text_area.insert(tk.END, f"\n... и ещё {len(numbers) - limit} чисел")

    def display_bytes(self, data: bytes, limit=2000):
        """Отображает байты: если все печатные (коды 32-126, плюс \n \r \t), то как текст, иначе hex."""
        self.text_area.delete(1.0, tk.END)
        # Проверяем, является ли содержимое текстовым
        printable = True
        for b in data:
            if b not in (9, 10, 13) and (b < 32 or b > 126):
                printable = False
                break
        if printable:
            try:
                text = data.decode('utf-8')
                self.text_area.insert(tk.END, text)
            except UnicodeDecodeError:
                printable = False
        if not printable:
            # Показываем шестнадцатеричный дамп
            hex_str = ' '.join(f'{b:02x}' for b in data[:limit])
            self.text_area.insert(tk.END, hex_str)
            if len(data) > limit:
                self.text_area.insert(tk.END, f"\n... и ещё {len(data)-limit} байт")

    def save_result(self):
        """Сохраняет текущий результат (числа или байты) в файл, выбранный пользователем."""
        if self.last_result_numbers is None and self.last_result_bytes is None:
            messagebox.showwarning("Нет результата", "Сначала выполните шифрование или дешифрование")
            return

        # Определяем тип результата и расширение по умолчанию
        if self.last_result_numbers is not None:
            def_ext = ".txt"
            filetypes = [("Текстовые файлы", "*.txt"), ("Все файлы", "*.*")]
            default_name = "encrypted.txt"
        else:
            def_ext = ".bin"
            filetypes = [("Все файлы", "*.*")]
            default_name = "decrypted.bin"

        filename = filedialog.asksaveasfilename(defaultextension=def_ext,
                                                filetypes=filetypes,
                                                initialfile=default_name)
        if not filename:
            return

        try:
            if self.last_result_numbers is not None:
                with open(filename, 'w', encoding='utf-8') as f:
                    f.write(' '.join(str(x) for x in self.last_result_numbers))
            else:
                with open(filename, 'wb') as f:
                    f.write(self.last_result_bytes)
            messagebox.showinfo("Сохранение", "Файл успешно сохранён")
        except Exception as e:
            messagebox.showerror("Ошибка сохранения", str(e))


def main():
    root = tk.Tk()
    app = RabinApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()