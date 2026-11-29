cipher = bytes.fromhex("02271f3c05670e3e29011317260601225b312c1617012074143a232b2f20241b2b770024171d3508")
plain  = b"THM{thisisafakeflag}"
key = bytes([c ^ p for c, p in zip(cipher[:5], plain[:5])])
print(key)
