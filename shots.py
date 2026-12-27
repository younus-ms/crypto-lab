#!/usr/bin/env python3
"""يصوّر محطات ويجمع قصاصات اللوحة في صورة واحدة للمراجعة"""
import subprocess, sys, os
from PIL import Image
nums = sys.argv[1:]
outs = []
for n in nums:
    p = f'/downloads/n{n}.png'
    subprocess.run(['google-chrome','--headless=new','--disable-gpu','--no-sandbox','--hide-scrollbars',
                    '--window-size=1240,1000', '--virtual-time-budget=5000',
                    f'--screenshot={p}', f'file:///workspace/crypto-lab/Crypto-Lab.html#/s{n}'],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    im = Image.open(p).crop((0, 150, 1240, 800))
    outs.append((n, im))
W = 1240
H = sum(im.height for _, im in outs)
sheet = Image.new('RGB', (W, H), (5,10,20))
y = 0
for n, im in outs:
    sheet.paste(im, (0, y)); y += im.height
sheet.save('/downloads/sheet.png')
print('sheet', sheet.size, 'stations', nums)
