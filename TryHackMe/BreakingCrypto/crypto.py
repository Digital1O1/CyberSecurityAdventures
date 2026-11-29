from sympy import factorint
from Crypto.Util.number import inverse

n = 43941819371451617899582143885098799360907134939870946637129466519309346255747

print("Factoring...")
factors = factorint(n)
p, q = list(factors.keys())

print(f"p = {p}")
print(f"q = {q}")

phi_n = (p - 1) * (q - 1)
e = 65537
d = inverse(e, phi_n)
print(f"d = {d}")
