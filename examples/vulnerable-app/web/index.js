const _ = require('lodash');
const axios = require('axios');

function mergeSettings(defaults, userInput) {
  return _.merge({}, defaults, userInput);
}

async function fetchProfile(url) {
  const res = await axios.get(url);
  return res.data;
}

module.exports = { mergeSettings, fetchProfile };
