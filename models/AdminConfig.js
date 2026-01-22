const mongoose = require('mongoose');

const adminConfigSchema = new mongoose.Schema(
  {
    languages: {
      type: [String],
      default: ['it', 'en']
    },
    defaultLang: {
      type: String,
      default: 'it'
    },
    totp: {
      enabled: { type: Boolean, default: false },
      secretEnc: { type: String, default: '' },
      iv: { type: String, default: '' },
      tag: { type: String, default: '' }
    }
  },
  { timestamps: true }
);

module.exports = mongoose.model('AdminConfig', adminConfigSchema);
