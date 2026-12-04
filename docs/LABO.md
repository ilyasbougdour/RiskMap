# Laboratoire de démonstration

Le laboratoire est un réseau **isolé** de machines virtuelles, dont une machine volontairement vulnérable
(Metasploitable 2). Il permet de montrer de vraies CVE sans aucun risque.

> Metasploitable 2 est volontairement vulnérable : ne jamais la relier à un réseau réel (pas de mode « pont »,
> pas de NAT). Uniquement un réseau **host-only**.

## 1. Récupérer Metasploitable 2

Archive officielle (environ 865 Mo) : <https://sourceforge.net/projects/metasploitable/files/Metasploitable2/>
(`metasploitable-linux-2.0.0.zip`, MD5 `abb0a95bd4422397ed235a7284e2ed7f`). Identifiants : `msfadmin` / `msfadmin`.

## 2a. Avec VMware Workstation

1. Extraire l'archive, par exemple dans `E:\VMs\Metasploitable2`.
2. Dans `Metasploitable.vmx` (ou les réglages de la VM), mettre la carte réseau en **host-only** et désactiver la seconde :
   ```
   ethernet0.connectionType = "hostonly"
   ethernet1.present = "FALSE"
   ```
3. Démarrer la VM. Le réseau host-only de VMware (VMnet1) est souvent `192.168.56.0/24` ou `192.168.x.0/24` :
   la VM y reçoit une adresse par DHCP (ex. `192.168.56.128`).

## 2b. Avec VirtualBox

1. Fichier → Gestionnaire de réseau hôte : réseau host-only `192.168.56.0/24` (créé par défaut).
2. Nouvelle VM Linux (Ubuntu 32 bits, 512 Mo), disque existant : `Metasploitable.vmdk`.
3. Réseau : « Réseau privé hôte » uniquement.

## 3. Scanner avec RiskMap

1. Lancer RiskMap, choisir le réseau host-only dans la liste (ex. `192.168.56.0/24`), « Lancer le scan ».
2. Durée attendue : 40 à 50 secondes la première fois (requêtes à la NVD), moins ensuite grâce au cache.

Résultat attendu sur Metasploitable : 24 ports ouverts, risque critique, versions identifiées vsftpd 2.3.4, OpenSSH 4.7p1,
ISC BIND 9.4.2, Apache httpd 2.2.8, Samba 3.0.20, ProFTPD 1.3.1, MySQL 5.0.51a ; porte dérobée sur le port 1524.

## Problèmes courants

| Symptôme | Cause | Solution |
|---|---|---|
| Aucune machine trouvée, `ping` répond « Défaillance générale » | Un VPN avec « kill switch » bloque le réseau local | Autoriser le réseau local dans le VPN, ou le couper pendant le scan |
| Des versions restent « non déterminées » (Telnet, SMTP, MySQL, ProFTPD) | Ces services cherchent le nom DNS du client avant de saluer ; sans DNS sur le labo, ils répondent après 10 à 20 s | Garder l'attente des bannières à 25 s (Paramètres → Scan) |
| Une machine Windows du labo n'apparaît pas | Le pare-feu Windows bloque le ping | Laisser « Retrouver par ARP » coché (Paramètres → Scan) ; la machine doit être sur le même réseau que l'ordinateur |
| Aucune CVE, « recherche impossible » | Pas d'accès à Internet pour la NVD | Faire un premier scan avec Internet (le cache sert ensuite hors ligne) |
