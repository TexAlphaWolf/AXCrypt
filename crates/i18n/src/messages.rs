//! Translation table: one line per key, English first, then Italian.

use crate::Lang;

/// Declares the [`Msg`] keys and their texts. Every key must give both
/// translations, so a missing one is a compile error.
macro_rules! messages {
    ($($key:ident => $en:literal, $it:literal;)*) => {
        /// A translatable user interface message.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Msg {
            $($key,)*
        }

        impl Msg {
            /// Every key, in table order.
            pub const ALL: &'static [Msg] = &[$(Msg::$key,)*];

            /// Text of this message in `lang`.
            pub fn text(self, lang: Lang) -> &'static str {
                match (self, lang) {
                    $(
                        (Msg::$key, Lang::En) => $en,
                        (Msg::$key, Lang::It) => $it,
                    )*
                }
            }
        }
    };
}

messages! {
    // ---- core errors ----
    ErrIo => "I/O error: {0}", "errore di I/O: {0}";
    ErrDecode => "invalid binary structure: {0}", "struttura binaria non valida: {0}";
    ErrFormatLimit => "format limit exceeded: {0}", "limite del formato superato: {0}";
    ErrBadMagic => "invalid format magic or version", "magic o versione del formato non validi";
    ErrUnsupportedAlgo => "unsupported algorithm (field {0})", "algoritmo non supportato (campo {0})";
    ErrKdf => "key derivation (Argon2id) failed: {0}", "derivazione chiave (Argon2id) fallita: {0}";
    ErrDecrypt => "decryption failed: wrong password/keyfile or tampered data",
        "decifratura fallita: password/keyfile errati o dati manomessi";
    ErrEncrypt => "encryption failed", "cifratura fallita";
    ErrNoMatchingSlot => "wrong password/keyfile: no key slot matches",
        "password/keyfile errati: nessuno slot corrisponde";
    ErrSlotsTampered => "the key slot list has been tampered with",
        "lista degli slot (accesso) manomessa";
    ErrSlotFull => "no free key slots (maximum reached)",
        "non ci sono slot liberi (massimo raggiunto)";
    ErrLastSlot => "cannot remove the last key slot: the archive would become inaccessible",
        "impossibile rimuovere l'ultimo slot: l'archivio resterebbe inaccessibile";
    ErrBadSignature => "invalid signature: the archive is not authentic or has been tampered with",
        "firma non valida: l'archivio non è autentico o è stato manomesso";
    ErrUntrustedSigner => "archive signed by an untrusted key",
        "archivio firmato da una chiave non fidata";
    ErrCorrupt => "archive truncated or corrupt: {0}", "archivio troncato o corrotto: {0}";
    ErrIntegrity => "file integrity check failed: {0}", "verifica integrità file fallita: {0}";
    ErrBadIdentity => "invalid identity file", "file identità non valido";
    ErrRecoveryBadMagic => "invalid recovery file or different version",
        "file di recupero non valido o di versione diversa";
    ErrRecoveryMismatch => "the recovery file does not match this archive",
        "il file di recupero non corrisponde a questo archivio";
    ErrRecoveryTooDamaged => "damage too extensive: {0} corrupt blocks, {1} parity blocks available",
        "danno troppo esteso: {0} blocchi corrotti, parità disponibile {1}";
    ErrRecoveryParams => "invalid recovery parameters: {0}", "parametri di recupero non validi: {0}";

    // ---- shared messages ----
    ErrorPrefix => "Error: {0}", "Errore: {0}";
    PasswordsMismatch => "passwords do not match", "le password non coincidono";
    KeyfileCreated => "{0}-byte keyfile created: {1}", "Keyfile da {0} byte creato: {1}";
    Extracted => "Extracted {0} files to {1}", "Estratti {0} file in {1}";
    PasswordUpdated => "Password updated (data not recompressed).",
        "Password aggiornata (dati non ricompressi).";
    KeyAdded => "New access key added.", "Nuova chiave d'accesso aggiunta.";
    KeyRemoved => "Access key removed.", "Chiave d'accesso rimossa.";
    AlreadyIntact => "Archive already intact: no repair needed.",
        "Archivio già integro: nessuna riparazione necessaria.";
    CurrentPassword => "Current password", "Password attuale";
    NewPassword => "New password", "Nuova password";
    AuthPassword => "Authorizing password", "Password autorizzante";

    // ---- CLI: errors and context ----
    NoFilesIn => "no files to archive in {0}", "nessun file da archiviare in {0}";
    KeyfileTooShort => "keyfile too short: use at least 16 bytes (32 recommended)",
        "keyfile troppo corto: usa almeno 16 byte (consigliati 32)";
    CtxSaveIdentity => "saving identity", "salvataggio identità";
    CtxSavePublic => "saving public key", "salvataggio chiave pubblica";
    CtxWriteKeyfile => "writing keyfile", "scrittura keyfile";
    CtxLoadIdentity => "loading identity", "caricamento identità";
    CtxReadPassword => "reading password", "lettura password";
    CtxCreateOutDir => "creating output folder", "creazione cartella di output";
    CtxReadKeyfile => "reading keyfile {0}", "lettura keyfile {0}";
    CtxReadNewKeyfile => "reading new keyfile", "lettura nuovo keyfile";
    CtxReadTargetKeyfile => "reading keyfile of the key to remove",
        "lettura keyfile della chiave da rimuovere";
    CtxReadTrusted => "reading trusted key", "lettura chiave fidata";

    // ---- CLI: prompts ----
    PromptPassword => "Password", "Password";
    PromptConfirm => "Confirm {0}", "Conferma {0}";
    PromptValidKeyPassword => "Password of a valid key", "Password di una chiave valida";
    PromptNewKeyPassword => "Password of the new key", "Password della nuova chiave";
    PromptRemovePassword => "Password of the key TO REMOVE", "Password della chiave DA RIMUOVERE";
    WarnShortPassword => "Warning: short password. Use a long passphrase plus the keyfile.",
        "Attenzione: password corta. Usa una passphrase lunga + il keyfile.";

    // ---- CLI: output ----
    RecCreated => "Recovery record created: {0} ({1} data blocks + {2} parity, block size {3} bytes, overhead {4} bytes)",
        "Recovery record creato: {0} ({1} blocchi dati + {2} di parità, blocco {3} byte, overhead {4} byte)";
    RecTolerates => "Tolerates up to {0} damaged blocks.", "Tollera fino a {0} blocchi danneggiati.";
    RepairedCli => "Repaired {0} of {1} blocks (parity {2}). Result: {3}",
        "Riparati {0} blocchi su {1} (parità {2}). Risultato: {3}";
    IdentityCreated => "Identity created:", "Identità creata:";
    IdentityPrivate => "private", "privata";
    IdentityPublic => "public", "pubblica";
    IdentityKeepSecret => "Keep the private file secret (e.g. on the USB drive).",
        "Conserva il file privato come un segreto (es. sulla USB).";
    KeyfileKeepUsb => "Keep it on the USB drive: the archive cannot be opened without it.",
        "Tienilo sulla chiavetta USB: senza di esso l'archivio non si apre.";
    Archiving => "Archiving {0} files...", "Archiviazione di {0} file...";
    ArchiveCreatedCli => "Archive created: {0} ({1} unique blocks)",
        "Archivio creato: {0} ({1} blocchi unici)";
    ListPath => "PATH", "PERCORSO";
    ListSize => "SIZE", "DIMENSIONE";
    ListTotal => "Total: {0} files", "Totale: {0} file";
    InfoFormat => "Format version", "Formato versione";
    InfoSigner => "Signed by", "Firmato da";
    InfoArgon => "Argon2id (slot)", "Argon2id (slot)";
    InfoArgonValue => "{0} KiB, {1} iterations, {2} lanes", "{0} KiB, {1} iterazioni, {2} lane";
    InfoKeys => "Access keys", "Chiavi d'accesso";
    InfoChunks => "Unique blocks", "Blocchi unici";
    InfoFiles => "Files", "File";
    Ratio => "Original: {0} bytes  →  Archive: {1} bytes  ({2}% of the original)",
        "Originale: {0} byte  →  Archivio: {1} byte  ({2}% dell'originale)";

    // ---- CLI: help ----
    CliAbout => "Compressed and encrypted archiver", "Archiviatore compresso e cifrato";
    HelpUsage => "Usage:", "Uso:";
    HelpCommands => "Commands", "Comandi";
    HelpOptions => "Options", "Opzioni";
    HelpArguments => "Arguments", "Argomenti";
    HelpHelp => "Print help", "Mostra l'aiuto";
    HelpVersion => "Print version", "Mostra la versione";
    HelpHelpCmd => "Print this message or the help of the given subcommand(s)",
        "Mostra questo messaggio o l'aiuto dei sottocomandi indicati";
    HelpLang => "Interface language: en, it (default: system language)",
        "Lingua dell'interfaccia: en, it (predefinita: lingua di sistema)";
    CmdKeygen => "Generate a signing key pair (identity) and its .pub file.",
        "Genera una coppia di chiavi di firma (identità) e il file .pub.";
    ArgKeygenOut => "Path of the identity file to create (e.g. I:\\keys\\identity.axid)",
        "Percorso del file identità da creare (es. I:\\chiavi\\identity.axid)";
    CmdMakekeyfile => "Create a random 256-bit keyfile (keep it on the USB drive).",
        "Crea un keyfile casuale da 256 bit (da tenere sulla USB).";
    ArgLen => "Length in bytes (default 32 = 256 bits).", "Lunghezza in byte (default 32 = 256 bit).";
    CmdPack => "Compress, encrypt and sign a folder or a file.",
        "Comprime, cifra e firma una cartella o un file.";
    ArgLevel => "zstd level (1-22, default 9).", "Livello zstd (1-22, default 9).";
    CmdUnpack => "Extract an archive (verifies the signature, then decrypts).",
        "Estrae un archivio (verifica firma, poi decifra).";
    ArgTrust => "Trusted key .pub file: only accept archives signed by it.",
        "File .pub della chiave fidata: accetta solo archivi firmati da essa.";
    CmdList => "List the contained files (requires password + keyfile).",
        "Elenca i file contenuti (richiede password + keyfile).";
    CmdInfo => "Show archive information (header, sizes, dedup).",
        "Mostra informazioni sull'archivio (header, dimensioni, dedup).";
    CmdChangepw => "Change the password (and optionally the keyfile) of an archive.",
        "Cambia la password (ed eventualmente il keyfile) di un archivio.";
    ArgCurrentKeyfile => "Current keyfile.", "Keyfile attuale.";
    ArgChangepwNewKeyfile => "New keyfile (to change it; otherwise the current one is kept).",
        "Nuovo keyfile (se vuoi cambiarlo; altrimenti resta quello attuale).";
    CmdAddkey => "Add another access key (password/keyfile) to the archive.",
        "Aggiunge una seconda chiave d'accesso (password/keyfile) all'archivio.";
    ArgAddkeyKeyfile => "Keyfile of an already valid key (authorizes the addition).",
        "Keyfile di una chiave già valida (autorizza l'aggiunta).";
    ArgAddkeyNewKeyfile => "Keyfile of the new key (default: the current one).",
        "Keyfile della nuova chiave (default: lo stesso attuale).";
    CmdRmkey => "Remove an access key. Requires a valid key to authorize it.",
        "Rimuove una chiave d'accesso. Richiede una chiave valida che autorizzi.";
    ArgRmkeyKeyfile => "Keyfile of a valid key that authorizes the operation.",
        "Keyfile di una chiave valida che autorizza l'operazione.";
    ArgTargetKeyfile => "Keyfile of the key TO REMOVE (default: the authorizing one).",
        "Keyfile della chiave DA RIMUOVERE (default: lo stesso autorizzante).";
    CmdProtect => "Create a recovery file (.rec) with Reed-Solomon parity.",
        "Crea un file di recupero (.rec) con parità Reed-Solomon.";
    ArgProtectOut => "Recovery file to create (default: <input>.rec).",
        "File .rec da creare (default: <input>.rec).";
    ArgRedundancy => "Redundancy percentage (1-100, default 10).",
        "Ridondanza percentuale (1-100, default 10).";
    CmdRepair => "Repair a damaged archive using the recovery file.",
        "Ripara un archivio danneggiato usando il file di recupero.";
    ArgRepairRec => "Recovery file (default: <input>.rec).", "File .rec (default: <input>.rec).";
    ArgRepairOut => "Repaired file to write (default: <input>.repaired).",
        "File riparato da scrivere (default: <input>.repaired).";

    // ---- GUI: frame ----
    AppTagline => "encrypted archiver", "archiviatore cifrato";
    TabPack => "Create archive", "Crea archivio";
    TabUnpack => "Extract", "Estrai";
    TabKeys => "Keys", "Chiavi";
    TabRecovery => "Recovery", "Recupero";
    TabSettings => "Settings", "Impostazioni";
    StatusReady => "Ready.", "Pronto.";
    StatusWorking => "Working…", "In corso…";

    // ---- GUI: widgets ----
    BtnFile => "File", "File";
    BtnFolder => "Folder", "Cartella";
    BtnBrowse => "Browse", "Sfoglia";
    BtnShow => "Show", "Mostra";
    BtnHide => "Hide", "Nascondi";
    StrengthWeak => "Weak", "Debole";
    StrengthFair => "Fair", "Media";
    StrengthStrong => "Strong", "Forte";
    StrengthExcellent => "Excellent", "Eccellente";
    GenTitle => "Password generator", "Generatore password";
    GenLength => "Length", "Lunghezza";
    GenGenerate => "Generate", "Genera";
    GenCopy => "Copy", "Copia";
    GenUse => "Use", "Usa";
    GenStrength => "strength: {0} bit", "robustezza: {0} bit";

    // ---- GUI: fields ----
    FldInput => "Folder/file", "Cartella/file";
    FldArchive => "Archive (.axc)", "Archivio (.axc)";
    FldIdentity => "Identity (.axid)", "Identità (.axid)";
    FldKeyfileUsb => "Keyfile (USB)", "Keyfile (USB)";
    FldKeyfile => "Keyfile", "Keyfile";
    FldPassword => "Password", "Password";
    FldConfirmPassword => "Confirm password", "Conferma password";
    FldConfirmNew => "Confirm new", "Conferma nuova";
    FldValidPassword => "Valid password", "Password valida";
    FldRemovePassword => "Password to remove", "Password da rimuovere";
    FldCompression => "Compression", "Compressione";
    FldDestination => "Destination", "Destinazione";
    FldTrusted => "Trusted key (.pub)", "Chiave fidata (.pub)";
    FldIdentityFile => "File (.axid)", "File (.axid)";
    FldKeyfileFile => "Keyfile file", "File keyfile";
    FldRedundancy => "Redundancy", "Ridondanza";
    FldRecFile => "Recovery (.rec)", "Recupero (.rec)";
    FldRepairedOut => "Repaired output", "Uscita riparata";
    FldLanguage => "Language", "Lingua";

    // ---- GUI: cards and actions ----
    CardPack => "Create archive", "Crea archivio";
    ChkMakeRec => "Also create a recovery record", "Crea anche recovery record";
    CardUnpack => "Extract archive", "Estrai archivio";
    BtnExtract => "Extract", "Estrai";
    CardKeygen => "Generate signing identity", "Genera identità di firma";
    BtnKeygen => "Generate identity", "Genera identità";
    CardMakeKeyfile => "Create keyfile (256 bits)", "Crea keyfile (256 bit)";
    BtnMakeKeyfile => "Create keyfile", "Crea keyfile";
    CardChangepw => "Change password", "Cambia password";
    CardAddkey => "Add key", "Aggiungi chiave";
    CardRmkey => "Remove key", "Rimuovi chiave";
    CardProtect => "Create recovery record (.rec)", "Crea recovery record (.rec)";
    BtnProtect => "Create recovery record", "Crea recovery record";
    CardRepair => "Repair damaged archive", "Ripara archivio danneggiato";
    BtnRepair => "Repair", "Ripara";
    CardSettings => "Settings", "Impostazioni";
    LangAuto => "Automatic (system language)", "Automatica (lingua di sistema)";
    SettingsSaved => "Settings saved.", "Impostazioni salvate.";
    SettingsSaveFailed => "could not save the settings: {0}", "impossibile salvare le impostazioni: {0}";

    // ---- GUI: results ----
    NewPasswordsMismatch => "new passwords do not match", "le nuove password non coincidono";
    InvalidInput => "invalid input folder or file", "cartella o file di input non valido";
    NoFiles => "no files to archive", "nessun file da archiviare";
    ErrKeyfile => "keyfile: {0}", "keyfile: {0}";
    MsgArchiveCreated => "Archive created: {0} files, {1} blocks, {2} → {3} bytes.",
        "Archivio creato: {0} file, {1} blocchi, {2} → {3} byte.";
    MsgRecoveryParity => " Recovery: {0} parity blocks.", " Recovery: {0} blocchi di parità.";
    MsgIdentityCreated => "Identity created: {0} (+ {1})", "Identità creata: {0} (+ {1})";
    MsgRecCreated => "Recovery record: {0} data blocks + {1} parity (tolerates {1} damaged).",
        "Recovery record: {0} blocchi dati + {1} parità (tollera {1} danneggiati).";
    MsgRepaired => "Repaired {0} blocks. Result: {1}", "Riparati {0} blocchi. Risultato: {1}";
}
