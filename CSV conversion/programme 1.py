import os

f = open(r'C:\Users\Admin\Documents\SAE 1.02\CSV conversion\evenementSAE_15_2025.ics', 'r', encoding='utf-8')
contenu = f.read()
f.close()

lignes = contenu.split('\n')

uid = ""
dtstart = ""
dtend = ""
summary = ""
location = ""
description = ""

for ligne in lignes:
    if ligne.startswith('UID:'):
        uid = ligne.split(':', 1)[1].strip()
    elif ligne.startswith('DTSTART:'):
        dtstart = ligne.split(':', 1)[1].strip()
    elif ligne.startswith('DTEND:'):
        dtend = ligne.split(':', 1)[1].strip()
    elif ligne.startswith('SUMMARY:'):
        summary = ligne.split(':', 1)[1].strip()
    elif ligne.startswith('LOCATION:'):
        location = ligne.split(':', 1)[1].strip()
    elif ligne.startswith('DESCRIPTION:'):
        description = ligne.split(':', 1)[1].strip()

dtstart = dtstart.replace('Z', '')
annee = dtstart[0:4]
mois = dtstart[4:6]
jour = dtstart[6:8]
date = jour + "-" + mois + "-" + annee

heure = dtstart[9:11] + ":" + dtstart[11:13]

dtend = dtend.replace('Z', '')
h_debut = int(dtstart[9:11])
m_debut = int(dtstart[11:13])
h_fin = int(dtend[9:11])
m_fin = int(dtend[11:13])
duree_h = h_fin - h_debut
duree_m = m_fin - m_debut
if duree_m < 0:
    duree_h -= 1
    duree_m += 60
duree = str(duree_h).zfill(2) + ":" + str(duree_m).zfill(2)

modalite = "CM"

desc_parts = description.split('\\n')
groupe = ""
prof = ""
for part in desc_parts:
    part = part.strip()
    if part and ("RT" in part or "S" in part):
        groupe = part
    elif part and len(part) > 3:
        prof = part

csv = uid + ";" + date + ";" + heure + ";" + duree + ";" + modalite + ";" + summary + ";" + location + ";" + prof + ";" + groupe

print(csv)