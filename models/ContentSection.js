const mongoose = require('mongoose');

/**
 * ContentSection è il model canonico (source of truth) per i contenuti:
 * - un documento per (lang, section)
 * - il model legacy "Content" dovrebbe essere usato solo per soft-migration/fallback
 *   finché non viene rimosso da server.js e dal codice applicativo.
 */

const contentSectionSchema = new mongoose.Schema(
  {
    lang: {
      type: String,
      required: true,
      trim: true,
      lowercase: true
    },
    section: {
      type: String,
      required: true,
      enum: ['home', 'about', 'contact']
    },
    /**
     * Model “nuovo” (multi-lingua/multi-sezione).

     */
    data: {
      type: mongoose.Schema.Types.Mixed,
      // evita reference condivisa tra documenti
      default: () => ({})
    }
  },
  {
    timestamps: true,
    // evita che {} venga rimosso automaticamente (utile per sezioni inizialmente vuote)
    minimize: false
  }
);

contentSectionSchema.index({ lang: 1, section: 1 }, { unique: true });

module.exports = mongoose.model('ContentSection', contentSectionSchema);
