"use strict";
/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */
// TypeScript-generated helpers for ES module interop (import * / default imports).
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.ensureFileIsPassed = ensureFileIsPassed;
exports.handleZipFileUpload = handleZipFileUpload;
exports.checkUploadSize = checkUploadSize;
exports.checkFileType = checkFileType;
exports.handleXmlUpload = handleXmlUpload;
exports.handleYamlUpload = handleYamlUpload;
const node_fs_1 = __importDefault(require("node:fs"));
const node_vm_1 = __importDefault(require("node:vm"));
const node_path_1 = __importDefault(require("node:path"));
const promises_1 = require("node:stream/promises");
const js_yaml_1 = __importDefault(require("js-yaml"));
const unzipper_1 = __importDefault(require("unzipper"));
const challengeUtils = __importStar(require("../lib/challengeUtils"));
const datacache_1 = require("../data/datacache");
const utils = __importStar(require("../lib/utils"));
const xml_1 = require("../lib/xml");

// Rejects the request with 400 if no file was uploaded.
function ensureFileIsPassed({ file }, res, next) {
    if (file != null) {
        next();
    }
    else {
        return res.status(400).json({ error: 'File is not passed' });
    }
}

// Extracts zip entries into uploads/complaints/. Only checks that the resolved path is
// somewhere under the app directory, so "../" entries can still escape (file-write challenge).
async function extractZipBuffer(buffer) {
    const directory = await unzipper_1.default.Open.buffer(buffer);
    for (const entry of directory.files) {
        const fileName = entry.path;
        const absolutePath = node_path_1.default.resolve('uploads/complaints/' + fileName);
        challengeUtils.solveIf(datacache_1.challenges.fileWriteChallenge, () => { return absolutePath === node_path_1.default.resolve('ftp/legal.md'); });
        if (absolutePath.includes(node_path_1.default.resolve('.'))) {
            await (0, promises_1.pipeline)(entry.stream(), node_fs_1.default.createWriteStream('uploads/complaints/' + fileName));
        }
    }
}

// Handles .zip uploads (extracting them if the challenge is enabled) and responds 204;
// passes other file types on.
async function handleZipFileUpload({ file }, res, next) {
    if (!(file?.originalname?.toLowerCase().endsWith('.zip') ?? false)) {
        next();
        return;
    }
    if (((file?.buffer) != null) && utils.isChallengeEnabled(datacache_1.challenges.fileWriteChallenge)) {
        try {
            await extractZipBuffer(file.buffer);
        }
        catch (err) {
            next(err);
            return;
        }
    }
    res.status(204).end();
}

// Marks the upload-size challenge solved for files over 100 kB; never blocks the request.
function checkUploadSize({ file }, res, next) {
    if (file != null) {
        challengeUtils.solveIf(datacache_1.challenges.uploadSizeChallenge, () => { return file?.size > 100000; });
    }
    next();
}

// Checks the file extension: records the upload-type challenge, then only lets .pdf and .zip through.
function checkFileType({ file }, res, next) {
    const fileType = file?.originalname.substr(file.originalname.lastIndexOf('.') + 1).toLowerCase();
    const allowedFileTypes = ['pdf', 'xml', 'zip', 'yml', 'yaml'];
    challengeUtils.solveIf(datacache_1.challenges.uploadTypeChallenge, () => {
        return !fileType || !allowedFileTypes.includes(fileType);
    });
    // CYB331 FIX (CWE-434): enforce the allowlist on the server instead of only recording
    // the challenge. The complaint form offers .pdf and .zip, so those are the only types
    // accepted; anything else (.php, .html, .svg, no extension, ...) is rejected with 400
    // and never reaches the zip/xml/yaml handlers.
    const permittedFileTypes = ['pdf', 'zip'];
    if (!fileType || !permittedFileTypes.includes(fileType)) {
        res.status(400).json({ error: 'File type not allowed. Only .pdf and .zip files can be uploaded.' });
        return;
    }
    next();
}

// Handles .xml uploads: parses the XML (XXE challenges) and always answers with a
// "deprecated" error (410), or 503 if parsing timed out. Passes other file types on.
async function handleXmlUpload({ file }, res, next) {
    if (!(file?.originalname?.toLowerCase().endsWith('.xml') ?? false)) {
        next();
        return;
    }
    challengeUtils.solveIf(datacache_1.challenges.deprecatedInterfaceChallenge, () => { return true; });
    if (((file?.buffer) != null) && utils.isChallengeEnabled(datacache_1.challenges.deprecatedInterfaceChallenge)) { // XXE attacks in Docker/Heroku containers regularly cause "segfault" crashes
        const data = file.buffer.toString();
        try {
            const xmlString = await (0, xml_1.parseXmlString)(data);
            challengeUtils.solveIf(datacache_1.challenges.xxeFileDisclosureChallenge, () => { return (utils.matchesEtcPasswdFile(xmlString) || utils.matchesSystemIniFile(xmlString)); });
            res.status(410);
            next(new Error('B2B customer complaints via file upload have been deprecated for security reasons: ' + utils.trunc(xmlString, 400) + ' (' + file.originalname + ')'));
        }
        catch (err) {
            const errorMessage = err instanceof Error ? err.message : String(err);
            if (errorMessage.includes('Script execution timed out')) {
                if (challengeUtils.notSolved(datacache_1.challenges.xxeDosChallenge)) {
                    challengeUtils.solve(datacache_1.challenges.xxeDosChallenge);
                }
                res.status(503);
                next(new Error('Sorry, we are temporarily not available! Please try again later.'));
            }
            else {
                res.status(410);
                next(new Error('B2B customer complaints via file upload have been deprecated for security reasons: ' + errorMessage + ' (' + file.originalname + ')'));
            }
        }
    }
    else {
        res.status(410);
        next(new Error('B2B customer complaints via file upload have been deprecated for security reasons (' + file?.originalname + ')'));
    }
}

// Handles .yml/.yaml uploads: parses the YAML in a sandbox with a 2 s timeout (YAML-bomb
// challenge) and answers 410, or 503 on timeout/overflow. Any other file ends with 204.
function handleYamlUpload({ file }, res, next) {
    if (!((file?.originalname?.toLowerCase().endsWith('.yml') ?? false) || (file?.originalname?.toLowerCase().endsWith('.yaml') ?? false))) {
        res.status(204).end();
        return;
    }
    challengeUtils.solveIf(datacache_1.challenges.deprecatedInterfaceChallenge, () => { return true; });
    if (((file?.buffer) != null) && utils.isChallengeEnabled(datacache_1.challenges.deprecatedInterfaceChallenge)) {
        const data = file.buffer.toString();
        try {
            const sandbox = { yaml: js_yaml_1.default, data };
            node_vm_1.default.createContext(sandbox);
            const yamlString = node_vm_1.default.runInContext('JSON.stringify(yaml.load(data))', sandbox, { timeout: 2000 });
            res.status(410);
            next(new Error('B2B customer complaints via file upload have been deprecated for security reasons: ' + utils.trunc(yamlString, 400) + ' (' + file.originalname + ')'));
        }
        catch (err) {
            const errorMessage = err instanceof Error ? err.message : String(err);
            if (errorMessage.includes('Invalid string length') || errorMessage.includes('Script execution timed out')) {
                if (challengeUtils.notSolved(datacache_1.challenges.yamlBombChallenge)) {
                    challengeUtils.solve(datacache_1.challenges.yamlBombChallenge);
                }
                res.status(503);
                next(new Error('Sorry, we are temporarily not available! Please try again later.'));
            }
            else {
                res.status(410);
                next(new Error('B2B customer complaints via file upload have been deprecated for security reasons: ' + errorMessage + ' (' + file.originalname + ')'));
            }
        }
    }
    else {
        res.status(410);
        next(new Error('B2B customer complaints via file upload have been deprecated for security reasons (' + file?.originalname + ')'));
    }
}
//# sourceMappingURL=fileUpload.js.map