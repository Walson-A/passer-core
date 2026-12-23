"""The README demo: shortened output of a real run, replayed as an animated SVG."""
from text import T
t=T(); W,H=1400,520; fs=21; lh=33; L=[];css=[];TOTAL=17
white,out,dim='#f5f6f8','#b3b6be','#74777f'
n=0
def line(px,y,spans,at,typed=0):
    global n; n+=1; x=px; g=''
    for s,c,f in spans: g+=t.text(x,y,s,f,fs,c); x+=t.width(f,fs,s)
    a=at/TOTAL*100; b=(at+typed)/TOTAL*100; k=f'l{n}'
    if typed:
        chars=sum(len(s) for s,_,_ in spans); w=x-px
        css.append(f'@keyframes {k}{{0%,{a:.2f}%{{transform:scaleX(0);animation-timing-function:steps({chars})}}{b:.2f}%,100%{{transform:scaleX(1)}}}}.{k}{{transform-origin:{px}px 0;animation:{k} {TOTAL}s infinite}}')
        L.append(f'<clipPath id="c{n}"><rect class="{k}" x="{px}" y="{y-26}" width="{w+4:.0f}" height="36"/></clipPath><g clip-path="url(#c{n})">{g}</g>')
    else:
        css.append(f'@keyframes {k}{{0%,{a:.2f}%{{opacity:0}}{a+.01:.2f}%,100%{{opacity:1}}}}.{k}{{animation:{k} {TOTAL}s infinite}}')
        L.append(f'<g class="{k}">{g}</g>')
cmd=lambda s:[('$ ',dim,'mono'),(s,white,'monob')]
o=lambda s:[(s,out,'mono')]
A,B=32,744; y0=104
y=lambda r:y0+r*lh
line(A,y(0),cmd('passer-core serve --invite --inbox Inbox'),.3,1.3)
line(A,y(1),o('PC is serving as a0bdf490c6…'),2)
line(A,y(2),o('  receiving files into Inbox'),2)
line(A,y(4),o('One-time join link (valid 10 min).'),2.3)
line(A,y(5),o('passer-core://join?v=1&g=8b776162d8ed…'),2.3)
line(B,y(0),cmd("passer-core join 'passer-core://…' --name Laptop"),3.6,1.5)
line(B,y(1),o('Joined "Home" as Laptop.'),5.7)
line(B,y(2),o('The inviting device should show the'),5.7)
line(B,y(3),[('code ',out,'mono'),('113354',white,'monob'),('. If it does not, run `remove`',out,'mono')],5.7)
line(B,y(4),o('there.'),5.7)
line(A,y(7),o('Laptop joined (e59899e510). Check that'),5.9)
line(A,y(8),[('it shows the code ',out,'mono'),('113354',white,'monob'),('.',out,'mono')],5.9)
line(B,y(6),cmd('passer-core send PC video.mp4'),7.6,1.1)
line(B,y(7),o('{ "bytes": 3000000, "name": "video.mp4" }'),9.3)
line(B,y(9),cmd('passer-core call PC device.info'),10.4,1.1)
line(B,y(10),o('{ "name": "PC", "os": "linux",'),11.8)
line(B,y(11),o('  "arch": "x86_64", "version": "0.1.0" }'),11.8)
def pane(x,name):
    return f'<rect x="{x}" y="1" width="686" height="518" rx="20" fill="#141416" stroke="#fff" stroke-opacity=".09" stroke-width="2"/>'+t.text(x+31,50,name,'interb',22,'#8d9098')
panes=pane(1,'PC')+pane(713,'Laptop')
body=''.join(L)
open('demo.svg','w').write(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" role="img" aria-label="Two terminals: a PC prints a one-time invitation, a laptop joins with it, both show the same six-digit code, then the laptop sends a file and calls device.info"><style>{"".join(css)}@media (prefers-reduced-motion:reduce){{*{{animation:none!important}}}}</style><defs>{t.defs()}</defs>{panes}{body}</svg>')
