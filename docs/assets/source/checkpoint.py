"""The README figure of the permission checkpoint."""
from text import T
t=T();W,H=1600,560
cols=[('Member','in the group?'),('Input','well formed?'),('Rule','allow, ask, deny'),('Approval','if the rule asks'),('Indicator','if it must show'),('Session','can be stopped'),('Journal','never content')]
x0=330;dx=165;xs=[x0+i*dx for i in range(7)]
ya,yb=290,440
g=''
for i,(x,(a,b)) in enumerate(zip(xs,cols)):
    g+=t.text(x,100,a,'interb',27,'#f5f6f8','middle')+t.text(x,136,b,'inter',19.5,'#9a9da5','middle')
    g+=f'<rect x="{x-7}" y="180" width="14" height="320" rx="7" fill="url(#gate)"/>'
def beam(y,x1,x2): return f'<path d="M{x1} {y}H{x2}" stroke="#a9bbe6" stroke-width="16" opacity=".5" filter="url(#b)"/><path d="M{x1} {y}H{x2}" stroke="#fff" stroke-width="5" stroke-linecap="round"/>'
b=beam(ya,236,1500)+f'<path d="M1478 {ya-20}L1500 {ya}L1478 {ya+20}" fill="none" stroke="#fff" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/>'
b+=beam(yb,236,xs[2]-20)
# the refusal is journaled too
b+=f'<path d="M{xs[2]+20} {yb}H{xs[6]-20}" stroke="#8d9098" stroke-width="4" stroke-dasharray="1 13" stroke-linecap="round"/>'
for x in xs: b+=f'<circle cx="{x}" cy="{ya}" r="11" fill="#fff"/>'
for x in xs[:2]: b+=f'<circle cx="{x}" cy="{yb}" r="11" fill="#fff"/>'
b+=f'<circle cx="{xs[2]}" cy="{yb}" r="17" fill="#1a1a1b" stroke="#fff" stroke-width="4"/><path d="M{xs[2]-7} {yb}h14" stroke="#fff" stroke-width="4" stroke-linecap="round"/>'
b+=f'<circle cx="{xs[6]}" cy="{yb}" r="11" fill="#8d9098"/>'
def who(y,a,c): return t.text(48,y-6,a,'interb',25,'#f5f6f8')+t.text(48,y+26,c,'mono',20,'#9a9da5')
b+=who(ya,'Laptop','file.drop')+who(yb,'AI agent','file.get')
open('checkpoint.svg','w').write(f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" role="img" aria-label="Every request crosses the same seven checks on the device that acts: member, input, rule, approval, indicator, session, journal. A laptop's file.drop goes through. An AI agent without a grant stops at the rule, and the refusal is journaled."><defs><linearGradient id="bg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#303130"/><stop offset=".55" stop-color="#1a1a1b"/><stop offset="1" stop-color="#0c0c0d"/></linearGradient><linearGradient id="gate" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#5a5c62"/><stop offset="1" stop-color="#2c2d30"/></linearGradient><filter id="b" filterUnits="userSpaceOnUse" x="0" y="0" width="{W}" height="{H}"><feGaussianBlur stdDeviation="10"/></filter>{t.defs()}</defs><rect width="{W}" height="{H}" rx="28" fill="url(#bg)"/>{g}{b}</svg>''')
