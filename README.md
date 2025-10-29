# 🚀 SshCertificateChecker


**Auteur**: Ayi NEDJIMI
**Version**: 1.0
**Date**: 2025-10-20

## 📋 Description

SshCertificateChecker est un outil d'analyse des cles serveur SSH. Il se connecte a un serveur SSH, parse le protocole SSH-2.0, extrait les algorithmes de cle hote supportes et evalue leur niveau de securite.


## ✨ Fonctionnalites

- **Connexion SSH**: Etablit une connexion TCP au serveur SSH
- **Parsing protocole SSH-2.0**: Lecture du banner et parsing du message SSH_MSG_KEXINIT
- **Extraction des algorithmes**: Identification de tous les algorithmes de cle hote proposes
- **Detection d'algorithmes faibles**: Signale DSA, RSA<2048, et autres algorithmes obsoletes
- **Evaluation de securite**: Classement des algorithmes (Faible/Attention/Bon/Excellent)
- **Interface graphique**: Champs host/port et ListView pour les resultats
- **Export CSV**: Sauvegarde des resultats avec encodage UTF-8 BOM
- **Logging**: Journalisation dans %TEMP%\WinTools_SshCertificateChecker_log.txt


## Compilation

### Prerequis

- Visual Studio 2019 ou superieur avec outils C++
- Windows SDK 10.0 ou superieur

### Commande de compilation

Executer `go.bat` depuis un "Developer Command Prompt for VS":

```batch
go.bat
```

Ou compiler manuellement:

```batch
cl.exe /EHsc /W4 /O2 /D UNICODE /D _UNICODE ^
    SshCertificateChecker.cpp ^
    /link ^
    comctl32.lib ws2_32.lib user32.lib gdi32.lib ^
    /OUT:SshCertificateChecker.exe
```


# 🚀 Activer uniquement les algorithmes forts

# 🚀 Desactiver les cles host DSA et RSA faibles

# 🚀 Regenerer les cles si necessaire

# 🚀 ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key

# 🚀 ssh-keygen -t ecdsa -b 384 -f /etc/ssh/ssh_host_ecdsa_key

# 🚀 ssh-keygen -t rsa -b 4096 -f /etc/ssh/ssh_host_rsa_key

## 🚀 Utilisation

1. Lancer `SshCertificateChecker.exe`
2. Entrer le hostname ou l'adresse IP du serveur SSH
3. Verifier/modifier le port (22 par defaut)
4. Cliquer sur "Verifier" pour analyser le serveur
5. Consulter les algorithmes detectes dans le tableau
6. Identifier les algorithmes faibles a desactiver
7. Cliquer sur "Exporter CSV" pour sauvegarder les resultats


## Colonnes du ListView

| Colonne | Description |
|---------|-------------|
| **Host** | Hostname ou IP du serveur teste |
| **Port** | Port SSH (generalement 22) |
| **Key Type** | Type de cle (RSA, ECDSA, Ed25519, DSA) |
| **Key Size** | Taille de la cle en bits |
| **Algorithm** | Nom exact de l'algorithme SSH |
| **Security** | Evaluation de securite |


## Algorithmes supportes et evaluation

### FAIBLE - A desactiver immediatement

- **ssh-dss**: DSA 1024 bits - Obsolete et casse

### ATTENTION - Verifier la configuration

- **ssh-rsa**: RSA avec SHA-1 - Verifier que la taille est >= 2048 bits

### BON - Acceptable

- **rsa-sha2-256**: RSA avec SHA-256 (2048+ bits)
- **ecdsa-sha2-nistp256**: ECDSA P-256

### EXCELLENT - Recommande

- **rsa-sha2-512**: RSA avec SHA-512 (2048+ bits)
- **ecdsa-sha2-nistp384**: ECDSA P-384
- **ecdsa-sha2-nistp521**: ECDSA P-521
- **ssh-ed25519**: Ed25519 (algorithme moderne recommande)
- **sk-ecdsa-sha2-nistp256@openssh.com**: ECDSA avec cle de securite materielle
- **sk-ssh-ed25519@openssh.com**: Ed25519 avec cle de securite materielle


## Protocole SSH analyse

L'outil effectue les operations suivantes:

1. **Connexion TCP** au port SSH (22 ou autre)
2. **Lecture du banner** SSH-2.0 du serveur
3. **Envoi du banner** client
4. **Reception SSH_MSG_KEXINIT** (message type 20)
5. **Parsing des name-lists**:
   - kex_algorithms (ignore)
   - **server_host_key_algorithms** (analyse)
6. **Extraction et evaluation** de chaque algorithme


## ⚙️ Configuration serveur SSH recommandee

Pour un serveur SSH securise moderne, configurez `/etc/ssh/sshd_config`:

```
HostKeyAlgorithms ssh-ed25519,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512

HostKey /etc/ssh/ssh_host_ed25519_key
HostKey /etc/ssh/ssh_host_ecdsa_key
HostKey /etc/ssh/ssh_host_rsa_key

```


## Serveurs de test

Serveurs SSH publics pour tester l'outil:
- **github.com:22** - Configuration moderne
- **gitlab.com:22** - Configuration moderne
- **bitbucket.org:22** - Configuration moderne


## Remediation des problemes

### DSA detecte (CRITIQUE)

Action immediate:
1. Supprimer `/etc/ssh/ssh_host_dsa_key*`
2. Retirer `ssh-dss` de `HostKeyAlgorithms` dans sshd_config
3. Redemarrer sshd

### RSA avec SHA-1 detecte

Action recommandee:
1. Verifier la taille de la cle: `ssh-keygen -l -f /etc/ssh/ssh_host_rsa_key.pub`
2. Si < 2048 bits, regenerer: `ssh-keygen -t rsa -b 4096 -f /etc/ssh/ssh_host_rsa_key`
3. Preferer rsa-sha2-256 ou rsa-sha2-512 a ssh-rsa
4. Ajouter dans sshd_config: `HostKeyAlgorithms rsa-sha2-512,rsa-sha2-256`

### Absence d'Ed25519

Action recommandee:
1. Generer une cle Ed25519: `ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key`
2. Ajouter dans sshd_config: `HostKey /etc/ssh/ssh_host_ed25519_key`
3. Mettre en priorite: `HostKeyAlgorithms ssh-ed25519,...`


## 🔌 APIs Win32 utilisees

- **ws2_32.lib**: Sockets TCP, connect, send, recv
- **comctl32.lib**: ListView (LVS_REPORT)


## Architecture

- **Monolithique**: Un seul fichier .cpp
- **Unicode**: Support complet UNICODE/UTF-16
- **Threading**: std::thread pour checks asynchrones
- **RAII**: Classe AutoSocket pour gestion automatique des sockets
- **Mutex**: Protection des acces concurrents aux resultats
- **Parsing binaire**: Analyse des packets SSH au niveau octet


## Format CSV

Le fichier CSV exporte contient:
- En-tete: Host;Port;KeyType;KeySize;Algorithm;Security
- Encodage: UTF-8 avec BOM
- Separateur: Point-virgule (;)


## Logs

Les operations sont journalisees dans:
```
%TEMP%\WinTools_SshCertificateChecker_log.txt
```

Format: `YYYY-MM-DD HH:MM:SS - Message`

Contenu:
- Connexions SSH
- Banners recus
- Algorithmes detectes
- Erreurs de parsing


## Limitations connues

- **Taille de cle RSA**: L'outil ne peut pas determiner precisement la taille des cles RSA sans parser la cle complete
- **SSH-1**: Protocole SSH-1 non supporte (obsolete)
- **Timeouts**: Serveurs lents peuvent provoquer des timeouts
- **Parsing simplifie**: Le parsing SSH est minimal (suffisant pour les algorithmes de cle)


## 🔧 Troubleshooting

### "Timeout connexion"

- Verifier que le serveur SSH est accessible
- Verifier le pare-feu
- Essayer d'augmenter le timeout dans le code

### "Pas un serveur SSH-2.0 valide"

- Le serveur peut utiliser SSH-1 (obsolete)
- Le port peut ne pas etre un serveur SSH

### "Echec lecture KEXINIT"

- Le serveur peut avoir coupe la connexion
- Probleme de compatibilite de protocole


## 🚀 Cas d'usage

1. **Audit de conformite**: Verifier que tous les serveurs SSH respectent les standards de securite
2. **Migration**: Planifier la migration des serveurs avec algorithmes faibles
3. **Inventaire**: Cartographier les algorithmes SSH utilises dans l'infrastructure
4. **Test de configuration**: Valider les modifications de sshd_config


## Recommandations generales

1. **Desactiver DSA** sur tous les serveurs
2. **Migrer vers Ed25519** pour les nouvelles installations
3. **RSA minimum 2048 bits**, preferer 4096 bits
4. **Activer rsa-sha2-*** plutot que ssh-rsa
5. **Auditer regulierement** les serveurs SSH


## 📄 Licence

Outil developpe par Ayi NEDJIMI dans le cadre de la suite WinToolsSuite.


## Support

Pour toute question ou suggestion, consulter la documentation de WinToolsSuite.


- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

---

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>