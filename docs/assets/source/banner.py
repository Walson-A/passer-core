"""README banner and social preview card, as SVG. Render to PNG with any browser, at 2x for the banner."""
P='M112 88H655A384 384 0 0 1 655 857H303V1212H112V676H655A208 208 0 0 0 655 268H303V560H112Z'
def art(W,H,cy,mask,title=''):
    cx=W/2; s=.235
    # beam sits at y=651 in the logo's own coordinates
    px=cx-575*s; py=cy-651*s
    ph=dict(x=cx-606,y=cy-150,w=146,h=300); lx=cx+252; lw=320; lh=204; ly=cy-112
    b0=ph['x']+ph['w']; b1=lx-26
    r=lambda x,y,w,h,rx,**k:f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" '+' '.join(f'{a.replace("_","-")}="{v}"' for a,v in k.items())+'/>'
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}">
<defs>
<linearGradient id="bg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#303130"/><stop offset=".55" stop-color="#1a1a1b"/><stop offset="1" stop-color="#0c0c0d"/></linearGradient>
<linearGradient id="face" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#fff"/><stop offset="1" stop-color="#e3e3e4"/></linearGradient>
<linearGradient id="fold1" gradientUnits="userSpaceOnUse" x1="250" y1="190" x2="150" y2="330"><stop offset="0" stop-color="#b4b5b8"/><stop offset="1" stop-color="#fbfbfa"/></linearGradient>
<linearGradient id="fold2" gradientUnits="userSpaceOnUse" x1="200" y1="1110" x2="270" y2="1200"><stop offset="0" stop-color="#b0b1b4"/><stop offset="1" stop-color="#dededf"/></linearGradient>
<linearGradient id="rim" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#4b4c50"/><stop offset=".8" stop-color="#77797f"/><stop offset="1" stop-color="#f4f7ff"/></linearGradient>
<linearGradient id="rimL" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#f4f7ff"/><stop offset=".12" stop-color="#8a8c93"/><stop offset="1" stop-color="#47484c"/></linearGradient>
<radialGradient id="scrP" cx="1" cy=".5" r="1.1" gradientTransform="translate(0 0)"><stop offset="0" stop-color="#aab6cf"/><stop offset=".22" stop-color="#4c5466"/><stop offset=".6" stop-color="#1d1f26"/><stop offset="1" stop-color="#101114"/></radialGradient>
<radialGradient id="scrL" cx="0" cy=".55" r=".95"><stop offset="0" stop-color="#b4bfd6"/><stop offset=".2" stop-color="#535c70"/><stop offset=".6" stop-color="#1f2129"/><stop offset="1" stop-color="#101114"/></radialGradient>
<linearGradient id="deck" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#d9dde6"/><stop offset=".15" stop-color="#85878d"/><stop offset="1" stop-color="#4a4b4f"/></linearGradient>
<filter id="b1" filterUnits="userSpaceOnUse" x="0" y="0" width="{W}" height="{H}"><feGaussianBlur stdDeviation="5"/></filter>
<filter id="b2" filterUnits="userSpaceOnUse" x="0" y="0" width="{W}" height="{H}"><feGaussianBlur stdDeviation="26"/></filter>
<filter id="sh" x="-30%" y="-30%" width="160%" height="170%"><feDropShadow dx="0" dy="60" stdDeviation="42" flood-color="#000" flood-opacity=".65"/></filter>
<filter id="sd" x="-30%" y="-30%" width="160%" height="170%"><feDropShadow dx="0" dy="16" stdDeviation="16" flood-color="#000" flood-opacity=".5"/></filter>
</defs>
{r(0,0,W,H,28 if mask else 0,fill="url(#bg)")}
<g><path d="M{b0} {cy}H{b1}" stroke="#a9bbe6" stroke-width="20" opacity=".5" filter="url(#b2)"/>
<path d="M{b0} {cy}H{b1}" stroke="#cfdcff" stroke-width="10" opacity=".75" filter="url(#b1)"/>
<path d="M{b0} {cy}H{b1}" stroke="#fff" stroke-width="7"/>
<path d="M{b1-34} {cy-28}L{b1} {cy}L{b1-34} {cy+28}" fill="none" stroke="#cfdcff" stroke-width="12" opacity=".6" filter="url(#b1)" stroke-linecap="round" stroke-linejoin="round"/>
<path d="M{b1-34} {cy-28}L{b1} {cy}L{b1-34} {cy+28}" fill="none" stroke="#fff" stroke-width="7" stroke-linecap="round" stroke-linejoin="round"/></g>
<g filter="url(#sd)">{r(ph['x'],ph['y'],ph['w'],ph['h'],28,fill="#0b0b0c",stroke="url(#rim)",stroke_width=3)}
{r(ph['x']+8,ph['y']+8,ph['w']-16,ph['h']-16,21,fill="url(#scrP)")}
{r(ph['x']+ph['w']/2-20,ph['y']+17,40,11,5.5,fill="#08080a")}</g>
<g filter="url(#sd)">{r(lx,ly,lw,lh,18,fill="#0b0b0c",stroke="url(#rimL)",stroke_width=3)}
{r(lx+10,ly+10,lw-20,lh-20,9,fill="url(#scrL)")}
<path d="M{lx-34} {ly+lh+1}H{lx+lw+34}V{ly+lh+6}Q{lx+lw+34} {ly+lh+18} {lx+lw+16} {ly+lh+18}H{lx-16}Q{lx-34} {ly+lh+18} {lx-34} {ly+lh+6}Z" fill="url(#deck)"/>
<path d="M{lx+lw/2-38} {ly+lh+1}h76q-2 6-9 6h-58q-7 0-9-6Z" fill="#2c2d30"/></g>
<g transform="translate({px} {py}) scale({s})"><g filter="url(#sh)"><path d="{P}" fill="url(#face)"/></g>
<path d="M112 88L303 268V560H112Z" fill="url(#fold1)"/><path d="M303 1030V1212H112Z" fill="url(#fold2)"/>
<path d="{P}" fill="none" stroke="#fff" stroke-opacity=".7" stroke-width="5"/></g>
{title}</svg>'''
open('banner.svg','w').write(art(1600,480,240,True))
t='<text x="640" y="520" text-anchor="middle" font-family="Inter Display" font-weight="700" font-size="58" letter-spacing="-1" fill="#fff">passer-core</text><text x="640" y="570" text-anchor="middle" font-family="Inter" font-size="27" fill="#b4b6bc">Your devices, talking directly, and only to each other</text>'
def social():
    a=art(1600,800,300,False); 
    return a.replace('</svg>',t.replace('640"','800"',2).replace('y="520"','y="640"').replace('y="570"','y="700"').replace('58','76').replace('"27"','"34"')+'</svg>')
open('social.svg','w').write(social())
