import re
import csv
from collections import defaultdict, Counter
from datetime import datetime

class TcpdumpAnalyzer:
    def __init__(self, fichier_dump):
        self.fichier_dump = fichier_dump
        self.paquets = []
        self.statistiques = {
            'total_paquets': 0,
            'par_protocole': defaultdict(int),
            'par_ip_source': defaultdict(int),
            'par_ip_dest': defaultdict(int),
            'connexions_par_ip': defaultdict(int),
            'ports_cibles': defaultdict(int),
            'flags_tcp': defaultdict(int)
        }


    def _split_ip_port(self, value):

        if '.' in value:
            host, last = value.rsplit('.', 1)
            return host, last
        return value, 'N/A'

    def parser_ligne(self, ligne):
        pattern = r'(\d+:\d+:\d+\.\d+)\s+IP6?\s+(\S+)\s+>\s+(\S+):\s+Flags\s+\[([^\]]+)\].*length\s+(\d+)'
        match = re.search(pattern, ligne)

        if match:
            timestamp = match.group(1)
            src_full = match.group(2)
            dst_full = match.group(3)
            flags = match.group(4)
            length = int(match.group(5))

            ip_source, port_source = self._split_ip_port(src_full)
            ip_dest, port_dest = self._split_ip_port(dst_full)

            # Détermination du protocole
            lower_line = ligne.lower()
            if 'ssh' in lower_line or port_source == 'ssh' or port_dest == 'ssh':
                protocole = 'SSH'
            elif 'http' in lower_line or port_dest == '80' or port_dest == 'http':
                protocole = 'HTTP'
            elif 'domain' in lower_line or port_dest == '53':
                protocole = 'DNS'
            else:
                protocole = 'TCP'

            return {
                'timestamp': timestamp,
                'ip_source': ip_source,
                'port_source': port_source,
                'ip_dest': ip_dest,
                'port_dest': port_dest,
                'flags': flags,
                'protocole': protocole,
                'length': length
            }
        return None

    def analyser(self):
        
        with open(self.fichier_dump, 'r', encoding='utf-8', errors='ignore') as f:
            for ligne in f:
                paquet = self.parser_ligne(ligne)
                if paquet:
                    self.paquets.append(paquet)
                    
                    # actualisation
                    self.statistiques['total_paquets'] += 1
                    self.statistiques['par_protocole'][paquet['protocole']] += 1
                    self.statistiques['par_ip_source'][paquet['ip_source']] += 1
                    self.statistiques['par_ip_dest'][paquet['ip_dest']] += 1
                    self.statistiques['ports_cibles'][paquet['port_dest']] += 1
                    self.statistiques['flags_tcp'][paquet['flags']] += 1
                    
                    # Comptage des connexions 
                    if 'S' in paquet['flags']:
                        self.statistiques['connexions_par_ip'][paquet['ip_source']] += 1
        
        print(f"Analyse terminée: {self.statistiques['total_paquets']} paquets traités")

    def detecter_anomalies(self):
        anomalies = []
        
        # Détection de flood SYN (plus de 50 connexions par IP)
        for ip, count in self.statistiques['connexions_par_ip'].items():
            if count > 50:
                anomalies.append({
                    'type': 'SYN Flood Attack',
                    'severite': 'CRITIQUE',
                    'ip_source': ip,
                    'details': f'{count} tentatives de connexion SYN',
                    'recommandation': 'Bloquer immédiatement cette IP'
                })
        
        # Détection de scan de ports
        ip_ports = defaultdict(set)
        for paquet in self.paquets:
            ip_ports[paquet['ip_source']].add(paquet['port_dest'])
        
        for ip, ports in ip_ports.items():
            if len(ports) > 6:
                anomalies.append({
                    'type': 'Port Scanning',
                    'severite': 'ÉLEVÉE',
                    'ip_source': ip,
                    'details': f'Scan de {len(ports)} ports différents',
                    'recommandation': 'Surveiller et potentiellement bloquer'
                })
        
        # Détection de trafic excessif
        for ip, count in self.statistiques['par_ip_source'].items():
            if count > 2000:
                anomalies.append({
                    'type': 'Trafic Excessif',
                    'severite': 'MOYENNE',
                    'ip_source': ip,
                    'details': f'{count} paquets envoyés',
                    'recommandation': 'Vérifier la légitimité du trafic'
                })
        
        # Détection d'un scan SSH : 
        if paquet['protocole'] == 'SSH' and paquet['port_dest'].isdigit() and int(paquet['port_dest']) > 1024:
            anomalies.append({
                'type': 'SSH Port Scan',
                'severite': 'ÉLEVÉE',
                'ip_source': paquet['ip_source'],
                'details': f"Multiples connexions SSH vers des ports élevés",
                'recommandation': 'Vérifier une tentative de scan ou brute-force'
            })
        return anomalies
    def exporter_csv(self, fichier_csv='analyse_reseau.csv'):
        print(f"Export vers {fichier_csv}...")
        
        with open(fichier_csv, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(
                f,
                fieldnames=[
                    'timestamp', 'ip_source', 'port_source', 
                    'ip_dest', 'port_dest', 'flags', 
                    'protocole', 'length'
                ],
                delimiter=';'
            )
            writer.writeheader()
            writer.writerows(self.paquets)
        
        print(f"CSV créé: {fichier_csv}")

    def generer_html(self, fichier_html='dashboard.html'):
        print(f"Génération du dashboard HTML...")
        
        anomalies = [a for a in self.detecter_anomalies()]

        # Top 10 IP sources
        top_ips = sorted(
            self.statistiques['par_ip_source'].items(), 
            key=lambda x: x[1], reverse=True
        )[:10]
        
        # Top 10 ports ciblés
        top_ports = sorted(
            self.statistiques['ports_cibles'].items(), 
            key=lambda x: x[1], reverse=True
        )[:10]
        
        html_content = f"""<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dashboard Analyse Réseau - SAÉ1.05</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            padding: 20px;
            min-height: 100vh;
        }}
        .container {{
            max-width: 1400px;
            margin: 0 auto;
        }}
        h1 {{
            color: white;
            text-align: center;
            margin-bottom: 30px;
            font-size: 2.5em;
            text-shadow: 2px 2px 4px rgba(0,0,0,0.3);
        }}
        .grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
            gap: 20px;
            margin-bottom: 20px;
        }}
        .card {{
            background: white;
            border-radius: 15px;
            padding: 25px;
            box-shadow: 0 10px 30px rgba(0,0,0,0.3);
            transition: transform 0.3s ease;
        }}
        .card:hover {{
            transform: translateY(-5px);
        }}
        .card h2 {{
            color: #667eea;
            margin-bottom: 15px;
            font-size: 1.5em;
            border-bottom: 3px solid #667eea;
            padding-bottom: 10px;
        }}
        .stat {{
            display: flex;
            justify-content: space-between;
            padding: 10px;
            margin: 5px 0;
            background: #f8f9fa;
            border-radius: 8px;
            border-left: 4px solid #667eea;
        }}
        .stat-label {{
            font-weight: 600;
            color: #495057;
        }}
        .stat-value {{
            font-weight: bold;
            color: #667eea;
        }}
        .alert {{
            padding: 15px;
            margin: 10px 0;
            border-radius: 8px;
            border-left: 5px solid;
        }}
        .alert-critique {{
            background-color: #f8d7da;
            border-color: #dc3545;
            color: #721c24;
        }}
        .alert-elevee {{
            background-color: #fff3cd;
            border-color: #ffc107;
            color: #856404;
        }}
        .alert-moyenne {{
            background-color: #d1ecf1;
            border-color: #17a2b8;
            color: #0c5460;
        }}
        .alert h3 {{
            margin-bottom: 8px;
            font-size: 1.1em;
        }}
        .big-number {{
            font-size: 3em;
            font-weight: bold;
            color: #667eea;
            text-align: center;
            margin: 20px 0;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 15px;
        }}
        th, td {{
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #dee2e6;
        }}
        th {{
            background-color: #667eea;
            color: white;
            font-weight: 600;
        }}
        tr:hover {{
            background-color: #f8f9fa;
        }}
        .badge {{
            display: inline-block;
            padding: 5px 10px;
            border-radius: 20px;
            font-size: 0.85em;
            font-weight: 600;
        }}
        .badge-ssh {{ background-color: #28a745; color: white; }}
        .badge-http {{ background-color: #007bff; color: white; }}
        .badge-dns {{ background-color: #ffc107; color: black; }}
        .badge-tcp {{ background-color: #6c757d; color: white; }}
    </style>
</head>
<body>
    <div class="container">
        <h1> Dashboard Analyse Réseau - SAÉ1.05</h1>
        
        <div class="grid">
            <div class="card">
                <h2> Statistiques Générales</h2>
                <div class="big-number">{self.statistiques['total_paquets']}</div>
                <p style="text-align: center; color: #6c757d;">Paquets analysés</p>
                <div style="margin-top: 20px;">
"""

        for proto, count in self.statistiques['par_protocole'].items():
            html_content += f"""
                    <div class="stat">
                        <span class="stat-label"><span class="badge badge-{proto.lower()}">{proto}</span></span>
                        <span class="stat-value">{count} paquets</span>
                    </div>
"""

        html_content += """
                </div>
            </div>
            
            <div class="card">
                <h2> Anomalies Détectées</h2>
"""

        if anomalies:
            for anomalie in anomalies:
                severite_class = anomalie['severite'].lower().replace('é', 'e')
                html_content += f"""
                <div class="alert alert-{severite_class}">
                    <h3> {anomalie['type']}</h3>
                    <p><strong>IP:</strong> {anomalie['ip_source']}</p>
                    <p><strong>Détails:</strong> {anomalie['details']}</p>
                    <p><strong>Action:</strong> {anomalie['recommandation']}</p>
                </div>
"""
        else:
            html_content += """
                <p style="color: #28a745; text-align: center; padding: 20px;">
                     Aucune anomalie détectée
                </p>
"""

        html_content += """
            </div>
        </div>
        
        <div class="grid">
            <div class="card">
                <h2> Top 10 IP Sources</h2>
                <table>
                    <thead>
                        <tr>
                            <th>#</th>
                            <th>Adresse IP</th>
                            <th>Paquets</th>
                        </tr>
                    </thead>
                    <tbody>
"""

        for i, (ip, count) in enumerate(top_ips, 1):
            html_content += f"""
                        <tr>
                            <td>{i}</td>
                            <td>{ip}</td>
                            <td><strong>{count}</strong></td>
                        </tr>
"""

        html_content += """
                    </tbody>
                </table>
            </div>
            
            <div class="card">
                <h2> Top 10 Ports Ciblés</h2>
                <table>
                    <thead>
                        <tr>
                            <th>#</th>
                            <th>Port</th>
                            <th>Requêtes</th>
                        </tr>
                    </thead>
                    <tbody>
"""

        for i, (port, count) in enumerate(top_ports, 1):
            html_content += f"""
                        <tr>
                            <td>{i}</td>
                            <td>{port}</td>
                            <td><strong>{count}</strong></td>
                        </tr>
"""

        html_content += """
                    </tbody>
                </table>
            </div>
        </div>
"""

        html_content += """
        <div class="card">
            <h2> Graphique : IP les plus actives</h2>
"""
        if top_ips:
            max_count = top_ips[0][1]
            for ip, count in top_ips:
                pourcentage = (count / max_count) * 100 if max_count > 0 else 0
                html_content += f"""
            <div style="margin-bottom: 12px;">
                <strong>{ip}</strong> — {count} paquets
                <div style="background:#e9ecef; border-radius:6px; height:18px; margin-top:6px;">
                    <div style="width:{pourcentage}%; height:100%; background:#667eea; border-radius:6px;"></div>
                </div>
            </div>
"""
        else:
            html_content += """
            <p>Aucune donnée pour le graphique.</p>
"""
        html_content += """
        </div>
"""


        html_content += """
        <div class="card">
            <h2> Analyse TCP Flags</h2>
            <div class="grid" style="grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));">
"""

        for flag, count in self.statistiques['flags_tcp'].items():
            html_content += f"""
                <div class="stat">
                    <span class="stat-label">{flag}</span>
                    <span class="stat-value">{count}</span>
                </div>
"""

        html_content += f"""
            </div>
        </div>
        
        <div style="text-align: center; color: white; margin-top: 30px; padding: 20px;">
            <p>Rapport généré le {datetime.now().strftime('%d/%m/%Y à %H:%M:%S')}</p>
            <p>SAÉ1.05 - Traiter des données</p>
        </div>
    </div>
</body>
</html>
"""

        with open(fichier_html, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        print(f" Dashboard HTML créé: {fichier_html}")


    def afficher_rapport(self):
        print("\n" + "="*60)
        print(" RAPPORT D'ANALYSE RÉSEAU")
        print("="*60)
        print(f"\n Total de paquets analysés: {self.statistiques['total_paquets']}")
        
        print("\n Répartition par protocole:")
        for proto, count in sorted(self.statistiques['par_protocole'].items()):
            print(f"   {proto}: {count} paquets")
        
        anomalies = self.detecter_anomalies()

def main():
    print("""
   
    Analyseur de Trafic Réseau - SAÉ1.05               
    Détection d'activités suspectes                

    """)
    
    # Nom du fichier à analyser
    fichier_dump = 'DumpFile.txt'
    
    # Création de l'analyseur
    analyzer = TcpdumpAnalyzer(fichier_dump)
    
    # Analyse du fichier
    analyzer.analyser()
    
    # Affichage du rapport console
    analyzer.afficher_rapport()
    
    # Export CSV
    analyzer.exporter_csv('analyse_reseau.csv')

    # Génération du dashboard HTML (inclut le graphique)
    analyzer.generer_html('dashboard.html')
    
    print("\n Analyse terminée avec succès!")
    print("Fichiers générés:")
    print("   • analyse_reseau.csv (pour Excel)")
    print("   • dashboard.html (tableau de bord)")
    print("\n Ouvrez dashboard.html dans votre navigateur pour visualiser les résultats")


if __name__ == "__main__":
    main()
