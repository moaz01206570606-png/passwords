# -*- coding: utf-8 -*-
"""
برنامج قفل الفولدرات بكلمة سر (تشفير في نفس المكان)
التشفير: AES-256-GCM  |  اشتقاق المفتاح: scrypt
"""

import os
import shutil
import struct
import threading

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"FLK3"
META = "_folder_locker.meta"   # ملف فيه معلومات التحقق من كلمة السر
EXT = ".flk"                    # امتداد الملفات المشفّرة
CHUNK = 4 * 1024 * 1024         # التشفير على أجزاء 4MB عشان الملفات الكبيرة


# ----------------------------- المنطق الأساسي -----------------------------

def derive_key(password: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode("utf-8"))


def write_meta(folder: str, password: str) -> bytes:
    salt, nonce = os.urandom(16), os.urandom(12)
    key = derive_key(password, salt)
    check = AESGCM(key).encrypt(nonce, b"FLK-OK", MAGIC)
    with open(os.path.join(folder, META), "wb") as f:
        f.write(MAGIC + salt + nonce + check)
    return key


def read_meta_key(folder: str, password: str) -> bytes:
    path = os.path.join(folder, META)
    if not os.path.isfile(path):
        raise ValueError("الفولدر ده مش مقفول بالبرنامج.")
    data = open(path, "rb").read()
    if data[:4] != MAGIC:
        raise ValueError("ملف المعلومات تالف.")
    salt, nonce, check = data[4:20], data[20:32], data[32:]
    key = derive_key(password, salt)
    try:
        AESGCM(key).decrypt(nonce, check, MAGIC)
    except InvalidTag:
        raise ValueError("كلمة السر غلط.")
    return key


def encrypt_file(src: str, dst: str, key: bytes):
    aes = AESGCM(key)
    with open(src, "rb") as f, open(dst, "wb") as o:
        o.write(MAGIC)
        idx = 0
        cur = f.read(CHUNK)
        while True:
            nxt = f.read(CHUNK)
            final = not nxt
            nonce = os.urandom(12)
            ct = aes.encrypt(nonce, cur, struct.pack(">QB", idx, final))
            o.write(struct.pack(">I", len(ct)) + nonce + ct)
            if final:
                break
            cur, idx = nxt, idx + 1


def decrypt_file(src: str, dst: str, key: bytes):
    aes = AESGCM(key)
    with open(src, "rb") as f, open(dst, "wb") as o:
        if f.read(4) != MAGIC:
            raise ValueError("الملف مش مشفّر بالبرنامج: " + os.path.basename(src))
        idx = 0
        while True:
            hdr = f.read(4)
            if len(hdr) < 4:
                raise ValueError("ملف ناقص أو تالف: " + os.path.basename(src))
            (n,) = struct.unpack(">I", hdr)
            nonce, ct = f.read(12), f.read(n)
            pos = f.tell()
            final = not f.read(1)
            f.seek(pos)
            try:
                o.write(aes.decrypt(nonce, ct, struct.pack(">QB", idx, final)))
            except InvalidTag:
                raise ValueError("ملف تالف: " + os.path.basename(src))
            if final:
                break
            idx += 1


def list_files(folder: str, ext_filter=None):
    out = []
    for root, _, names in os.walk(folder):
        for n in names:
            if n == META:
                continue
            if ext_filter is True and not n.endswith(EXT):
                continue
            out.append(os.path.join(root, n))
    return out


def lock_folder(folder: str, password: str, progress=lambda i, n, name: None):
    if not os.path.isdir(folder):
        raise ValueError("الفولدر مش موجود.")
    if os.path.exists(os.path.join(folder, META)):
        raise ValueError("الفولدر ده مقفول بالفعل.")
    files = list_files(folder)
    key = write_meta(folder, password)
    for i, path in enumerate(files, 1):
        progress(i, len(files), os.path.basename(path))
        dst, tmp = path + EXT, path + EXT + ".tmp"
        try:
            encrypt_file(path, tmp, key)
            shutil.copystat(path, tmp)
            os.replace(tmp, dst)
            os.remove(path)
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)
    return len(files)


def unlock_folder(folder: str, password: str, progress=lambda i, n, name: None):
    if not os.path.isdir(folder):
        raise ValueError("الفولدر مش موجود.")
    key = read_meta_key(folder, password)   # بيتأكد من كلمة السر قبل لمس أي ملف
    files = list_files(folder, ext_filter=True)
    for i, path in enumerate(files, 1):
        progress(i, len(files), os.path.basename(path))
        orig, tmp = path[: -len(EXT)], path[: -len(EXT)] + ".tmp"
        if os.path.exists(orig):
            raise ValueError("فيه ملف بنفس الاسم موجود: " + os.path.basename(orig))
        try:
            decrypt_file(path, tmp, key)
            shutil.copystat(path, tmp)
            os.replace(tmp, orig)
            os.remove(path)
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)
    os.remove(os.path.join(folder, META))
    return len(files)


# ------------------------------- الواجهة -------------------------------

def run_gui():
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    root = tk.Tk()
    root.title("🔒 قفل الفولدرات")
    root.geometry("460x420")
    root.resizable(False, False)

    font = ("Segoe UI", 11)
    pad = {"padx": 20, "pady": 4}

    tk.Label(root, text="🔒 قفل الفولدرات بكلمة سر", font=("Segoe UI", 15, "bold")).pack(pady=(16, 8))

    folder_var, pw1, pw2 = tk.StringVar(), tk.StringVar(), tk.StringVar()

    tk.Label(root, text="الفولدر:", font=font, anchor="e").pack(fill="x", **pad)
    row = tk.Frame(root)
    row.pack(fill="x", padx=20)
    tk.Button(row, text="استعراض...", font=font,
              command=lambda: folder_var.set(filedialog.askdirectory() or folder_var.get())
              ).pack(side="right", padx=(6, 0))
    tk.Entry(row, textvariable=folder_var, font=font, justify="right").pack(side="right", fill="x", expand=True)

    tk.Label(root, text="كلمة السر:", font=font, anchor="e").pack(fill="x", **pad)
    tk.Entry(root, textvariable=pw1, show="•", font=font, justify="center").pack(fill="x", padx=20)

    tk.Label(root, text="تأكيد كلمة السر (عند القفل):", font=font, anchor="e").pack(fill="x", **pad)
    tk.Entry(root, textvariable=pw2, show="•", font=font, justify="center").pack(fill="x", padx=20)

    btns = tk.Frame(root)
    btns.pack(pady=14)
    bar = ttk.Progressbar(root, length=420)
    bar.pack(padx=20)
    status = tk.Label(root, text="", font=("Segoe UI", 10), wraplength=420)
    status.pack(pady=8)

    def set_busy(busy):
        for b in (b_lock, b_unlock):
            b.config(state="disabled" if busy else "normal")

    def progress(i, n, name):
        root.after(0, lambda: (bar.config(maximum=n, value=i), status.config(text=f"{i}/{n}  {name}", fg="black")))

    def work(mode):
        folder, p1, p2 = folder_var.get().strip(), pw1.get(), pw2.get()
        if not folder:
            return messagebox.showwarning("تنبيه", "اختار الفولدر الأول.")
        if not p1:
            return messagebox.showwarning("تنبيه", "اكتب كلمة السر.")
        if mode == "lock":
            if len(p1) < 6:
                return messagebox.showwarning("تنبيه", "كلمة السر لازم تكون 6 حروف على الأقل.")
            if p1 != p2:
                return messagebox.showwarning("تنبيه", "كلمتين السر مش متطابقين.")
            if not messagebox.askyesno(
                    "تأكيد", "هيتم تشفير كل الملفات في الفولدر.\n"
                             "لو نسيت كلمة السر مفيش أي طريقة لاسترجاعها.\n\nتكمل؟"):
                return

        set_busy(True)
        status.config(text="جاري الشغل...", fg="black")

        def task():
            try:
                fn = lock_folder if mode == "lock" else unlock_folder
                n = fn(folder, p1, progress)
                msg = f"✅ تم {'القفل' if mode == 'lock' else 'الفتح'} ({n} ملف)"
                root.after(0, lambda: (status.config(text=msg, fg="green"), pw1.set(""), pw2.set("")))
            except Exception as e:
                root.after(0, lambda: (status.config(text="❌ " + str(e), fg="red")))
            finally:
                root.after(0, lambda: set_busy(False))

        threading.Thread(target=task, daemon=True).start()

    b_lock = tk.Button(btns, text="🔒 قفل", font=font, width=14, bg="#3b5bdb", fg="white",
                       command=lambda: work("lock"))
    b_unlock = tk.Button(btns, text="🔓 فتح", font=font, width=14, command=lambda: work("unlock"))
    b_lock.pack(side="right", padx=6)
    b_unlock.pack(side="right", padx=6)

    root.mainloop()


if __name__ == "__main__":
    run_gui()
