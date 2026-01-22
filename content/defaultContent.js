// Default contenuti (IT)
// Tenuto separato per non gonfiare server.js

const DEFAULT_CONTENT = {
  home: {
    heroTitle: "L'Oro Verde della Tradizione Ligure",
    heroSubtitle: "Coltiviamo il vero Basilico Genovese D.O.P. con metodi biologici certificati.",
    qualityTitle: 'Un Disciplinare Rigoroso',
    qualityText: 'Qualità garantita.',
    qualityImageUrl: '',
    pillarsTitle: 'I Nostri Pilastri',
    pillars: [
      {
        icon: '🌿',
        title: 'Qualità D.O.P.',
        desc: "Garantiamo l'autenticità del Basilico Genovese D.O.P., rispettando i disciplinari di produzione più rigorosi per un gusto inimitabile."
      },
      {
        icon: '♻️',
        title: 'Metodo Biologico',
        desc: 'Utilizziamo solo concimi naturali e rotazione colturale per preservare la fertilità del suolo e la purezza totale del prodotto finale.'
      },
      {
        icon: '🌍',
        title: 'Sostenibilità',
        desc: "Riduzione dell'impronta ecologica grazie all'uso di energia rinnovabile e gestione efficiente delle risorse idriche locali."
      }
    ]
  },
  about: {
    headerKicker: 'La nostra essenza',
    headerTitle: 'Passione e Qualità dal cuore della Val di Magra',
    headerSubtitle: 'Una storia di radici profonde, terra fertile e dedizione quotidiana.',

    qualityTitlePrefix: 'Toccare con mano la',
    qualityTitleHighlight: 'Qualità',
    qualityParagraphBefore: 'Ogni nostra pianta di ',
    qualityParagraphStrong: 'Basilico Genovese D.O.P.',
    qualityParagraphAfter:
      " è il risultato di un'attenzione maniacale. Dalla selezione del seme alla gestione biologica del terreno, nulla è lasciato al caso.",
    qualityHighlights: [
      {
        icon: '🍃',
        title: 'Foglie Perfette',
        desc: 'Dimensioni ridotte, colore verde tenue e assenza di sentore di menta.'
      },
      {
        icon: '🧪',
        title: 'Purezza Biologica',
        desc: "Coltivazione certificata senza l'ausilio di sostanze chimiche di sintesi."
      }
    ],

    storyTitle: 'La Nostra Storia',
    storyText1: 'Siamo un’azienda agricola familiare.',
    storyText2: 'Passione e qualità.',

    infoCards: [
      { label: 'Varietà', value: 'Basilico Genovese D.O.P.' },
      { label: 'Certificazioni', value: 'D.O.P. & Bio ICEA' }
    ],

    experienceValue: '25+',
    experienceLabel: 'Anni di Esperienza',

    infrastructureTitle: 'Infrastruttura e Innovazione',
    infrastructureSubtitle: "Tecnologia all'avanguardia al servizio della tradizione agricola ligure.",
    infrastructureCards: [
      {
        icon: '🔬',
        title: 'Laboratori Avanzati',
        desc: 'Laboratori aperti alle ispezioni, garantendo la massima trasparenza e sicurezza alimentare secondo standard internazionali.'
      },
      {
        icon: '⚙️',
        title: 'Impianto Moderno',
        desc: 'Tecnologie di ultima generazione per la trasformazione in semilavorato, preservando aroma e colore originale.'
      },
      {
        icon: '📈',
        title: 'Capacità Produttiva',
        desc: "Una capacità che raggiunge le 200 tonnellate annue, servendo industrie e gastronomie d'eccellenza."
      }
    ],

    sustainabilityTitle: 'Il Nostro Impegno Sostenibile',
    sustainabilityItems: [
      { icon: '☀️', title: 'Energia Pulita', desc: 'Energia Rinnovabile lungo tutta la filiera produttiva.' },
      { icon: '💧', title: 'Zero Sprechi', desc: 'Recupero acque e gestione efficiente delle risorse idriche.' },
      { icon: '🌍', title: 'Impronta Verde', desc: "Riduzione costante dell'impronta ecologica certificata." }
    ]
  },
  contact: {
    headingTitle: 'Siamo qui per te.',
    introText:
      'Hai domande sulla nostra produzione o vuoi richiedere un preventivo per il nostro basilico semilavorato? Compila il modulo o utilizza i nostri contatti diretti.',

    locationsTitle: 'Le Nostre Sedi',
    locations: ['Via Nerchia s.n., Sarzana (SP)', 'San Maurizio C.se (TO)'],

    emailTitle: 'Email',
    email: 'azagricolailciliegio@gmail.com',

    phoneTitle: 'Telefono',
    phones: ['+39 338 1942538', '+39 334 1822402 (Maurizio Frignani)'],

    formSuccessTitle: 'Messaggio Inviato!',
    formSuccessText: 'Grazie per averci contattato. Ti risponderemo al più presto.',

    formNameLabel: 'Nome Completo',
    formNamePlaceholder: 'Mario Rossi',
    formEmailLabel: 'Email',
    formEmailPlaceholder: 'mario@esempio.it',
    formSubjectLabel: 'Oggetto',
    formSubjectPlaceholder: 'Richiesta informazioni',
    formMessageLabel: 'Messaggio',
    formMessagePlaceholder: 'Come possiamo aiutarti?',
    formSubmitLabel: 'Invia Messaggio',

    productSpecsTitle: 'Specifiche Prodotto',
    productSpecsSubtitle: "I nostri formati per l'industria e la gastronomia",
    productCards: [
      {
        badge: '01',
        title: 'Semi-Lavorato',
        rows: [
          { label: 'Formati:', value: 'Sacchi asettici da 10 kg e 20 kg' },
          { label: 'Tracciabilità:', value: 'Completa dal campo al finito' },
          { label: 'Scelta Olio:', value: 'Extra Vergine o Girasole' }
        ]
      },
      {
        badge: '02',
        title: 'Logistica & Distribuzione',
        rows: [
          { label: 'Destinazione:', value: 'Industrie, Pastifici, Gastronomie' },
          { label: 'Capacità:', value: 'Fino a 200 tonnellate' },
          { label: 'Processo:', value: 'Controllo temperatura costante' }
        ]
      }
    ]
  }
};

module.exports = { DEFAULT_CONTENT };
