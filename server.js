const express = require('express');
const cors = require('cors');
const { createResponseXML, signResponseXML } = require('./utils/response');
const { extractSAMLRequestAttributes, decodeBase64 } = require('./utils/request');
const { fetchPrivateKey, fetchPublicKey } = require('./utils/certificate');
const saml = require("@boxyhq/saml20").default;
const path = require('path');
const fs = require('fs');


const app = express();
app.use(cors());
app.use(express.urlencoded({ extended: true }));

// Test form endpoint
app.get('/', (req, res) => {
    try {
        const htmlPath = path.join(__dirname, 'index.html');
        const html = fs.readFileSync(htmlPath, 'utf8');
        res.send(html);
    } catch (err) {
        console.error('HTML file could not be read:', err);
        res.status(500).send('Error occurred while loading test form.');
    }
});

app.post('/auth/sso', async (req, res) => {
    try {
        const { uid, email, firstName, lastName, password, acsUrl, audience, issuer, relayState, privateKey, publicKey } = req.body;

        const xml = await createResponseXML({
            idpIdentityId: issuer || "http://localhost:3001",
            audience: audience || "https://api.360-wellbeing.com",
            acsUrl: acsUrl || "https://api.360-wellbeing.com/api/core/saml/assert",
            samlReqId: Math.ceil(Math.random() * 10),
            user: {
                uid,
                email,
                firstName,
                lastName,
                password,
            },
        });

        const xmlSigned = await signResponseXML(
            xml,
            privateKey || fetchPrivateKey(),
            publicKey || fetchPublicKey()
        );

        var uploadsPath = path.join(
            process.cwd(),
            `public/SAMLResponse.xml`
        );
        fs.writeFileSync(uploadsPath, xmlSigned);

        const encodedSamlResponse = Buffer.from(xmlSigned).toString("base64");

        const html = saml.createPostForm(acsUrl, [
            {
                name: "RelayState",
                value: relayState || "/",
            },
            {
                name: "SAMLResponse",
                value: encodedSamlResponse,
            },
        ]);

        // Disable or replace the CSP title
        res.set("Content-Security-Policy", "default-src 'self' 'unsafe-inline'");

        res.send(html);
    } catch (err) {
        console.error(err.toString());

        return res.send(err);
    }
});

app.get('/sso/callback', async (request, res) => {
    try {
        const isPost = request.method === "POST";

        let samlRequest, relayState, isDeflated;

        if (isPost) {
            relayState = request.body.RelayState;
            samlRequest = request.body.SAMLRequest;
            isDeflated = false;
        } else {
            relayState = request.query.RelayState;
            samlRequest = request.query.SAMLRequest;
            // sigAlg = req.query.SigAlg;
            // signature = req.query.Signature;

            isDeflated = true;
        }

        const rawRequest = await decodeBase64(samlRequest, isDeflated);

        const { id, audience, acsUrl, providerName, publicKey } =
            await extractSAMLRequestAttributes(rawRequest, isPost);

        if (isPost) {
            const { valid } = await saml.hasValidSignature(
                rawRequest,
                publicKey,
                null
            );
            if (!valid) {
                throw new ValidationError("Invalid signature");
            }
        }

        const params = new URLSearchParams({
            id,
            audience,
            acsUrl,
            providerName,
            relayState,
        });

        console.log("Callback =>");
        console.log(JSON.stringify(ctx.query, null, 2));
        console.log(JSON.stringify(ctx.request.body, null, 2));
        console.log(JSON.stringify(ctx.request.headers, null, 2));
        ctx.send({ params: params });
    } catch (err) {
        console.log("Callback =>");
        console.log(JSON.stringify(ctx.query, null, 2));
        console.log(JSON.stringify(ctx.request.body, null, 2));
        console.log(JSON.stringify(ctx.request.headers, null, 2));

        console.error(err.toString());

        return res.send(err);
    }
});

const port = process.env.PORT || 3001;
app.listen(port, () => console.log(`SSO test app listening at http://localhost:${port}`));