# Text as outlines: an SVG shown by GitHub as an image cannot load fonts.
from fontTools.ttLib import TTFont
from fontTools.pens.svgPathPen import SVGPathPen
F={'mono':'/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Regular.ttf','monob':'/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Bold.ttf','inter':'/usr/share/fonts/opentype/inter/Inter-Regular.otf','interb':'/usr/share/fonts/opentype/inter/Inter-SemiBold.otf'}
class T:
    def __init__(s): s.d={}; s.f={}
    def font(s,n):
        if n not in s.f:
            f=TTFont(F[n]); s.f[n]=(f.getGlyphSet(),f.getBestCmap(),f['head'].unitsPerEm)
        return s.f[n]
    def width(s,n,size,t):
        g,c,u=s.font(n); return sum(g[c[ord(x)]].width for x in t)*size/u
    def text(s,x,y,t,n,size,fill,anchor='start',extra=''):
        g,c,u=s.font(n); k=size/u
        if anchor=='middle': x-=s.width(n,size,t)/2
        out=[];adv=0
        for ch in t:
            gn=c[ord(ch)]; i=f'{n}{ord(ch)}'
            if ch!=' ':
                if i not in s.d:
                    p=SVGPathPen(g,lambda v:str(round(v))); g[gn].draw(p); s.d[i]=p.getCommands()
                out.append(f'<use href="#{i}" x="{round(adv)}"/>')
            adv+=g[gn].width
        return f'<g {extra} fill="{fill}"><g transform="translate({x:.1f} {y}) scale({k:.5f} {-k:.5f})">{"".join(out)}</g></g>'
    def defs(s): return ''.join(f'<path id="{i}" d="{d}"/>' for i,d in s.d.items())
