#!/usr/bin/env python3
"""
CTF RSA 弱素数解密脚本
用途：给定 n, e, ciphertext，分解 n 并解密密文。
可复用：修改脚本底部的 N, E, CIPHERTEXT 变量即可用于其他题目。
依赖：sympy, requests (可选，用于在线分解)
安装：pip install sympy requests
"""

import sympy
from sympy.ntheory import factorint
from math import gcd

# -------------------------- 在线分解（备选） --------------------------
def factor_with_factordb(n):
    """通过 factordb.com 的 API 分解 n，返回 {prime: exponent}。"""
    import requests
    try:
        resp = requests.get(f"http://factordb.com/api?query={n}", timeout=10)
        data = resp.json()
        if data["status"] != "FF":
            raise ValueError("FactorDB 未能完全分解")
        factors = {}
        for prime, exp in data["factors"]:
            factors[int(prime)] = int(exp)
        return factors
    except Exception as e:
        raise RuntimeError(f"FactorDB 分解失败: {e}")

# -------------------------- 整数转字节串 --------------------------
def int_to_bytes(x: int) -> bytes:
    """将大整数转换为大端字节串。"""
    if x == 0:
        return b'\x00'
    return x.to_bytes((x.bit_length() + 7) // 8, 'big')

# -------------------------- 核心解密逻辑 --------------------------
def solve_rsa(n: int, e: int, c: int) -> str:
    """输入 RSA 参数，返回解密后的明文字符串。"""
    print(f"[*] n = {n}\n[*] e = {e}\n[*] c = {c}")

    # 1. 分解 n
    print("[*] 尝试用 SymPy 分解 n...")
    try:
        factors = factorint(n, limit=10**7)  # 尝试 Pollard's rho 等
    except Exception:
        factors = {}
    
    # 检查是否完全分解为两个素数
    if factors and len(factors) == 2 and all(exp == 1 for exp in factors.values()):
        p, q = list(factors.keys())
    else:
        print("[!] SymPy 分解失败，尝试使用 FactorDB...")
        factors = factor_with_factordb(n)
        # 只取两个素数（若有多于两个素数，说明 n 不是标准的 RSA 模数）
        primes = [p for p, e in factors.items() if e == 1]
        if len(primes) != 2:
            # 如果有重复指数，也接受
            all_primes = []
            for p, exp in factors.items():
                all_primes.extend([p] * exp)
            if len(all_primes) != 2:
                raise ValueError(f"n 的素数因子数量不为 2，分解结果：{factors}")
            p, q = all_primes
        else:
            p, q = primes
    
    print(f"[+] p = {p}\n[+] q = {q}")

    # 2. 计算私钥 d
    phi = (p - 1) * (q - 1)
    # 确保 e 与 phi 互质
    if gcd(e, phi) != 1:
        raise ValueError("e 与 φ(n) 不互质，无法直接解密")
    d = pow(e, -1, phi)   # Python 3.8+
    print(f"[+] d = {d}")

    # 3. 解密
    m = pow(c, d, n)
    print(f"[+] 解密后的整数 m = {m}")

    # 4. 转换为字符串
    plain_bytes = int_to_bytes(m)
    # 尝试用 UTF-8 解码，失败则用 Latin-1 原样输出
    try:
        plaintext = plain_bytes.decode('utf-8')
    except UnicodeDecodeError:
        plaintext = plain_bytes.decode('latin-1')
    print(f"[+] 明文: {plaintext}")
    return plaintext

# -------------------------- 主程序入口 --------------------------
if __name__ == "__main__":
    # ========== 修改以下变量以适配不同题目 ==========
    N = 914224879713534891752745051672415462330144197757968187295993
    E = 17
    CIPHERTEXT = 152293808340616594229073242267037730353433147091103189533666
    # ===============================================

    flag = solve_rsa(N, E, CIPHERTEXT)