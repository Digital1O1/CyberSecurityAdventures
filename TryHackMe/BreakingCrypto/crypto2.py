from Crypto.Util.number import inverse, long_to_bytes
from Crypto.PublicKey import RSA

# Factors from PARI/GP
p = 205237461320000835821812139013267110933
q = 214102333408513040694153189550512987959
e = 65537

n = p * q
phi_n = (p - 1) * (q - 1)
d = inverse(e, phi_n)

print(f"p = {p}")
print(f"q = {q}")
print(f"d = {d}\n")

# Method A: Construct standard PEM Private Key
key = RSA.construct((n, e, d, p, q))
with open("private.pem", "wb") as f:
    f.write(key.export_key("PEM"))

print("Saved RSA private key to 'private.pem'")

# Method B: Decrypt ciphertext if you have an integer c
# c = <your_ciphertext_integer>
# m = pow(c, d, n)
# print("Decrypted Message:", long_to_bytes(m).decode(errors="ignore"))

phi_n = (p - 1) * (q - 1)
print("Phi(n) =", phi_n)
e = 65537
d = inverse(e, phi_n)
print("Private key (d):", d)

c = 9002431156311360251224219512084136121048022631163334079215596223698721862766

plaintext = pow(c, d, n)
flag = long_to_bytes(plaintext)
print(flag.decode())
print("Decrypted Plaintext:", flag)


'''
(CyberSecurity_Venv) D101@TheMachine:/mnt/d/CodingFolder/CyberSecurity/TryHackMe/BreakingCrypto$ gp
Reading GPRC: /etc/gprc
GPRC Done.

                             GP/PARI CALCULATOR Version 2.17.2 (released)
                     amd64 running linux (x86-64/GMP-6.3.0 kernel) 64-bit version
                     compiled: Mar  7 2025, gcc version 14.2.0 (Debian 14.2.0-17)
                               threading engine: pthread, nbthreads = 24
                            (readline v8.2 enabled, extended help enabled)

                                Copyright (C) 2000-2024 The PARI Group

PARI/GP is free software, covered by the GNU General Public License, and comes WITHOUT ANY WARRANTY
WHATSOEVER.

Type ? for help, \q to quit.
Type ?18 for how to get moral (and possibly technical) support.

parisize = 8000000, primelimit = 1048576, factorlimit = 1048576
? factor(43941819371451617899582143885098799360907134939870946637129466519309346255747)

  ***   at top-level: factor(439418193714516178995821438850987993609
  ***                 ^----------------------------------------------
  *** factor: the PARI stack overflows !
  current stack size: 8000000 (7.629 Mbytes)
  [hint] set 'parisizemax' to a nonzero value in your GPRC

  ***   Break loop: type 'break' to go back to GP prompt
break>
break> break

?
?
?
?
?
?
? default(parisize, "1G")
  ***   Warning: new stack size = 1000000000 (953.674 Mbytes).
? factor(43941819371451617899582143885098799360907134939870946637129466519309346255747)
%1 =
[205237461320000835821812139013267110933 1]

[214102333408513040694153189550512987959 1]
'''
