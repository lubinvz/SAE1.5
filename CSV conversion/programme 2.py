f = open(r'C:\Users\Admin\Documents\SAE 1.02\CSV conversion\ADE_RT1_Septembre2025_Decembre2025.ics', 'r', encoding='utf-8')
contenu = f.read()
f.close()

lignes = contenu.split('\n')

evenements = []

uid = ""
dtstart = ""
dtend = ""
summary = ""
location = ""
description = ""
dans_evenement = False

for ligne in lignes:
    ligne = ligne.strip()

    if ligne == 'BEGIN:VEVENT':
        dans_evenement = True
        uid = ""
        dtstart = ""
        dtend = ""
        summary = ""
        location = ""
        description = ""
    elif ligne == 'END:VEVENT':
        dans_evenement = False

        if dtstart:
            dtstart_clean = dtstart.replace('Z', '')
            annee = dtstart_clean[0:4]
            mois = dtstart_clean[4:6]
            jour = dtstart_clean[6:8]
            date = jour + "-" + mois + "-" + annee
            heure = dtstart_clean[9:11] + ":" + dtstart_clean[11:13]
        else:
            date = "vide"
            heure = "vide"
        if dtstart and dtend:
            dtend_clean = dtend.replace('Z', '')
            h_debut = int(dtstart_clean[9:11])
            m_debut = int(dtstart_clean[11:13])
            h_fin = int(dtend_clean[9:11])
            m_fin = int(dtend_clean[11:13])
            duree_h = h_fin - h_debut
            duree_m = m_fin - m_debut
            if duree_m < 0:
                duree_h -= 1
                duree_m += 60
            duree = str(duree_h).zfill(2) + ":" + str(duree_m).zfill(2)
        else:
            duree = "vide"

        modalite = "CM"
        
        desc_parts = description.split('\\n')
        groupe = "vide"
        prof = "vide"
        for part in desc_parts:
            part = part.strip()
            if part and ("RT" in part or "S" in part):
                groupe = part
            elif part and len(part) > 3:
                prof = part
        
        if not summary:
            summary = "vide"
        if not location:
            location = "vide"
        if not uid:
            uid = "vide"
        
        csv = uid + ";" + date + ";" + heure + ";" + duree + ";" + modalite + ";" + summary + ";" + location + ";" + prof + ";" + groupe
        evenements.append(csv)
    

    elif dans_evenement:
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

for evenement in evenements:
    print(evenement)