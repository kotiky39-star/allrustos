import numpy as np, os, math
from PIL import Image, ImageFilter
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, 'qah-assets')

def srgb(h):
    h=h.lstrip('#'); return np.array([int(h[i:i+2],16) for i in (0,2,4)],dtype=np.float32)/255.0

def make(name, W, H, p, seed=1, cover=False):
    rng=np.random.default_rng(seed)
    yy,xx=np.mgrid[0:H,0:W].astype(np.float32); X=xx/(W-1); Y=yy/(H-1); A=W/H
    top=srgb(p['top']); mid=srgb(p['mid']); bot=srgb(p['bot'])
    t=np.clip(Y*1.12,0,1)[...,None]
    img=np.where(t<0.55, top+(mid-top)*(t/0.55), mid+(bot-mid)*((t-0.55)/0.45))
    for cx,cy,rx,ry,col,st in p.get('glows',[]):
        c=srgb(col); g=np.exp(-((((X-cx)*A)/rx)**2+((Y-cy)/ry)**2))*st
        img=img*(1-g[...,None])+c*g[...,None]
    for ly in p.get('layers',[]):
        fv=ly['f'](X)
        # for cover, curves rotate slightly via using min dimension? keep
        d=(Y-fv)*H
        inside=np.clip(d/1.4+0.5,0,1)
        stops=ly['stops']; tt=np.clip(X,0,1)
        col=np.zeros((H,W,3),dtype=np.float32)
        for k in range(len(stops)-1):
            p0,c0=stops[k]; p1,c1=stops[k+1]; a=srgb(c0); b=srgb(c1)
            m=(tt>=p0)&(tt<=p1); loc=((tt-p0)/(p1-p0+1e-9))[...,None]
            seg=a+(b-a)*loc; col=np.where(m[...,None],seg,col)
        depth=np.clip(d/(H*ly.get('depth',0.33)),0,1)
        shade=ly.get('shade',(0.55,0.80))
        mul=(shade[0]+(shade[1]-shade[0])*(1-depth))[...,None]
        col=col*mul
        al=ly.get('alpha',1.0)*inside
        img=img*(1-al[...,None])+col*al[...,None]
        sig=ly.get('rim_sigma',2.0)
        rim=np.exp(-(np.maximum(d,0)/sig)**2)*(d>-sig*4)
        rimcol=srgb(ly.get('rim','#ffffff'))
        rimst=ly.get('rim_strength',0.45)
        rimx=0.30+0.70*np.clip((tt*ly.get('rim_falloff',2.2)+0.12),0,1)
        img=img*(1-(rim*rimst*rimx)[...,None])+rimcol*(rim*rimst*rimx)[...,None]
        sh=np.exp(-(np.maximum(d,0)/(ly.get('shadow_width',34)))**1.2)*inside*ly.get('shadow',0.18)
        img*=(1-sh[...,None])
    vig=np.clip((Y-p.get('vig_y',0.68))/0.32,0,1)**1.5*p.get('vig',0.18)
    img*=(1-vig[...,None])
    topv=np.clip((0.16-Y)/0.16,0,1)[...,None]*p.get('topv',0.0)
    img=img*(1-topv)+srgb(p.get('topv_col','#FFFFFF'))*topv
    # soft blur if cover style
    im=Image.fromarray((np.clip(img,0,1)*255+0.5).astype(np.uint8))
    if p.get('soft'):
        im=im.filter(ImageFilter.GaussianBlur(p['soft']))
    arr=np.asarray(im).astype(np.float32)/255
    arr=np.clip(arr+rng.normal(0,p.get('grain',0.006),(H,W,1)).astype(np.float32),0,1)
    Image.fromarray((arr*255+0.5).astype(np.uint8)).save(os.path.join(OUT,name),quality=94,subsampling=1)
    print(name, os.path.getsize(os.path.join(OUT,name))//1024,'KB')

def wave(base,a1=0.08,k1=1.0,a2=0.035,k2=2.3,p1=0.0,p2=0.4):
    return lambda X: base + a1*np.sin(X*k1*math.pi*1.35+p1) + a2*np.sin(X*k2*math.pi*1.8+p2) + 0.025*np.sin(X*5.1+1.2)

# Light silk
L=dict(top='#F7F4ED', mid='#E9EFE9', bot='#D6E4DF', vig=0.10, vig_y=0.62, topv=0.18, topv_col='#FFFDF8', grain=0.006,
 glows=[(0.16,0.18,0.46,0.36,'#FFF4E8',0.75),(0.84,0.22,0.40,0.32,'#FFE1D2',0.48),(0.28,0.62,0.48,0.30,'#BFE9E1',0.42),(0.74,0.72,0.4,0.3,'#E6D8F2',0.35)],
 layers=[
  dict(f=wave(0.50,0.09,0.9,0.035,1.9,0.6,1.1), stops=[(0,'#D9EFE8'),(0.45,'#E8E2F2'),(0.75,'#F8DDCF'),(1,'#D4EAE4')], alpha=0.62, shade=(0.88,1.03), depth=0.5, rim='#FFFFFF', rim_strength=0.42, rim_sigma=3.2, shadow=0.05),
  dict(f=wave(0.61,0.075,1.05,0.03,2.2,2.0,0.4), stops=[(0,'#A8DDD3'),(0.38,'#CBE8E1'),(0.65,'#EFD8EA'),(0.86,'#F8D0BD'),(1,'#BFE5DC')], alpha=0.78, shade=(0.80,1.0), depth=0.4, rim='#FFFFFF', rim_strength=0.55, rim_sigma=2.4, shadow=0.08),
  dict(f=wave(0.75,0.085,1.18,0.03,2.8,3.7,2.2), stops=[(0,'#7EC9BB'),(0.3,'#9AD8CF'),(0.55,'#C7E9E2'),(0.78,'#F1D8C7'),(1,'#E9B8A4')], alpha=0.86, shade=(0.68,0.98), depth=0.30, rim='#FFF9F2', rim_strength=0.5, rim_sigma=2.0, shadow=0.10),
  dict(f=wave(0.90,0.06,1.4,0.025,2.5,4.4,0.8), stops=[(0,'#5FB5A7'),(0.4,'#86CFC4'),(0.7,'#B5E1D9'),(1,'#DDD3C6')], alpha=0.72, shade=(0.55,0.9), depth=0.22, rim='#F5FFFC', rim_strength=0.34, rim_sigma=1.8, shadow=0.08),
 ])
make('wall-light.jpg',1920,1080,L,seed=11)

# Dark basin
D=dict(top='#0A1417', mid='#0D2022', bot='#050B0D', vig=0.30, vig_y=0.58, topv=0.0, grain=0.008,
 glows=[(0.67,0.62,0.40,0.34,'#1C756D',0.72),(0.84,0.74,0.3,0.26,'#E28B55',0.38),(0.22,0.42,0.42,0.38,'#1D3850',0.45),(0.48,0.1,0.45,0.30,'#234D4B',0.28)],
 layers=[
  dict(f=wave(0.61,0.12,0.82,0.04,1.8,0.3,1.2), stops=[(0,'#173C3B'),(0.4,'#1C5551'),(0.7,'#194743'),(1,'#2A4046')], alpha=0.74, shade=(0.55,1.05), depth=0.45, rim='#8FEBDD', rim_strength=0.55, rim_sigma=2.2, shadow=0.22, rim_falloff=1.6),
  dict(f=wave(0.72,0.10,1.12,0.035,2.4,1.8,2.2), stops=[(0,'#0A2224'),(0.4,'#104243'),(0.58,'#154B45'),(0.78,'#3A3A31'),(1,'#0B1A1E')], alpha=0.86, shade=(0.48,1.02), depth=0.36, rim='#6DDCCD', rim_strength=0.42, rim_sigma=1.8, shadow=0.25, rim_falloff=2.0),
  dict(f=wave(0.86,0.065,1.35,0.03,2.6,4.0,0.6), stops=[(0,'#071517'),(0.45,'#0B282B'),(0.8,'#2A3029'),(1,'#050D0F')], alpha=0.92, shade=(0.45,0.9), depth=0.24, rim='#EFC08E', rim_strength=0.22, rim_sigma=1.7, shadow=0.30, rim_falloff=2.8),
 ])
make('wall-dark.jpg',1920,1080,D,seed=23)

# Stage
S=dict(top='#0B1315', mid='#101D1E', bot='#060B0D', vig=0.35, vig_y=0.60, grain=0.009,
 glows=[(0.70,0.55,0.44,0.36,'#2B8B80',0.70),(0.83,0.66,0.30,0.27,'#F29A62',0.55),(0.34,0.48,0.42,0.35,'#213C55',0.5),(0.52,0.28,0.36,0.26,'#426A64',0.25)],
 layers=[
  dict(f=wave(0.56,0.10,0.72,0.035,1.7,0.5,0.2), stops=[(0,'#164344'),(0.45,'#1D5A55'),(0.62,'#24635A'),(0.82,'#3D4D42'),(1,'#1A2C35')], alpha=0.55, shade=(0.55,1.06), depth=0.4, rim='#9BF0E2', rim_strength=0.42, rim_sigma=3.0, shadow=0.18, rim_falloff=1.5),
  dict(f=wave(0.69,0.11,1.0,0.035,2.2,2.2,1.6), stops=[(0,'#0B2527'),(0.38,'#134845'),(0.6,'#1A544C'),(0.8,'#4A3B2D'),(1,'#08171A')], alpha=0.82, shade=(0.5,1.03), depth=0.34, rim='#74DCCC', rim_strength=0.42, rim_sigma=2.0, shadow=0.26, rim_falloff=2.0),
  dict(f=wave(0.85,0.07,1.25,0.028,2.5,4.0,0.4), stops=[(0,'#061315'),(0.4,'#0A2426'),(0.74,'#3C2F21'),(0.9,'#6C442B'),(1,'#061012')], alpha=0.92, shade=(0.45,0.88), depth=0.22, rim='#FFC491', rim_strength=0.30, rim_sigma=1.5, shadow=0.28, rim_falloff=3.2),
 ])
make('stage.jpg',1920,1080,S,seed=31)

# Cover 600x600: warm noise
C=dict(top='#163B38', mid='#1B3331', bot='#091416', vig=0.25, vig_y=0.65, grain=0.018,
 glows=[(0.68,0.36,0.55,0.48,'#F59A6B',0.86),(0.26,0.56,0.50,0.44,'#2CB5A5',0.68),(0.8,0.82,0.6,0.4,'#B0422A',0.55)],
 layers=[
  dict(f=wave(0.58,0.11,1.1,0.04,2.4,0.4,0.8), stops=[(0,'#1E6A63'),(0.4,'#5E9A8F'),(0.68,'#E7A37F'),(0.86,'#E0744E'),(1,'#7F5048')], alpha=0.72, shade=(0.6,1.05), depth=0.4, rim='#FFE3CF', rim_strength=0.42, rim_sigma=2.6, shadow=0.2),
  dict(f=wave(0.8,0.06,1.5,0.025,2.2,2.6,0.2), stops=[(0,'#0D2F2D'),(0.5,'#163E3A'),(0.8,'#A15B3D'),(1,'#081416')], alpha=0.86, shade=(0.55,0.95), depth=0.3, rim='#F5B58C', rim_strength=0.35, rim_sigma=1.8, shadow=0.24),
 ])
make('cover.jpg',600,600,C,seed=41,cover=True)
