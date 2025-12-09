const crypto = require("crypto");
const xmlbuilder = require("xmlbuilder");
const saml = require("@boxyhq/saml20").default;

const responseXPath =
  '/*[local-name(.)="Response" and namespace-uri(.)="urn:oasis:names:tc:SAML:2.0:protocol"]';

const randomId = () => {
  return "_" + crypto.randomUUID();
};

const createResponseXML = async (params) => {
  const { idpIdentityId, audience, acsUrl, user, samlReqId } = params;

  const authDate = new Date();
  const authTimestamp = authDate.toISOString();

  authDate.setMinutes(authDate.getMinutes() - 5);
  const notBefore = authDate.toISOString();

  authDate.setMinutes(authDate.getMinutes() + 10);
  const notAfter = authDate.toISOString();

  const inResponseTo = samlReqId;
  // const responseId = crypto.randomBytes(10).toString('hex');

  const attributes = [
    {
      "@Name": "urn:mace:dir:attribute-def:Email",
      "@NameFormat": "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
      "saml:AttributeValue": {
        "@xmlns:xs": "http://www.w3.org/2001/XMLSchema",
        "@xmlns:xsi": "http://www.w3.org/2001/XMLSchema-instance",
        "@xsi:type": "xs:string",
        "#text": user.email,
      },
    },
    {
      "@Name": "urn:mace:dir:attribute-def:FirstName",
      "@NameFormat": "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
      "saml:AttributeValue": {
        "@xmlns:xs": "http://www.w3.org/2001/XMLSchema",
        "@xmlns:xsi": "http://www.w3.org/2001/XMLSchema-instance",
        "@xsi:type": "xs:string",
        "#text": user.firstName,
      },
    },
    {
      "@Name": "urn:mace:dir:attribute-def:LastName",
      "@NameFormat": "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
      "saml:AttributeValue": {
        "@xmlns:xs": "http://www.w3.org/2001/XMLSchema",
        "@xmlns:xsi": "http://www.w3.org/2001/XMLSchema-instance",
        "@xsi:type": "xs:string",
        "#text": user.lastName,
      },
    },
  ];

  if (user.password) {
    attributes.push({
      "@Name": "urn:mace:dir:attribute-def:Password",
      "@NameFormat": "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
      "saml:AttributeValue": {
        "@xmlns:xs": "http://www.w3.org/2001/XMLSchema",
        "@xmlns:xsi": "http://www.w3.org/2001/XMLSchema-instance",
        "@xsi:type": "xs:string",
        "#text": user.password,
      },
    });
  }

  const attributeStatement = {
    "@xmlns:xs": "http://www.w3.org/2001/XMLSchema",
    "@xmlns:xsi": "http://www.w3.org/2001/XMLSchema-instance",
    "saml:Attribute": attributes,
  };

  const nodes = {
    "samlp:Response": {
      "@xmlns:samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
      "@Version": "2.0",
      "@ID": randomId(),
      "@Destination": acsUrl,
      // "@InResponseTo": inResponseTo,
      "@IssueInstant": authTimestamp,
      "saml:Issuer": {
        "@xmlns:saml": "urn:oasis:names:tc:SAML:2.0:assertion",
        "@Format": "urn:oasis:names:tc:SAML:2.0:assertion",
        "#text": idpIdentityId,
      },
      "samlp:Status": {
        "samlp:StatusCode": {
          "@Value": "urn:oasis:names:tc:SAML:2.0:status:Success",
        },
      },
      "saml:Assertion": {
        "@xmlns:saml": "urn:oasis:names:tc:SAML:2.0:assertion",
        "@Version": "2.0",
        "@ID": randomId(),
        "@IssueInstant": authTimestamp,
        "saml:Issuer": {
          "#text": idpIdentityId,
        },
        "saml:Subject": {
          "saml:NameID": {
            "@Format": "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
            "#text": user.uid,
          },
          "saml:SubjectConfirmation": {
            "@Method": "urn:oasis:names:tc:SAML:2.0:cm:bearer",
            "saml:SubjectConfirmationData": {
              "@NotBefore": notBefore,
              "@NotOnOrAfter": notAfter,
            },
          },
        },
        "saml:Conditions": {
          "@NotBefore": notBefore,
          "@NotOnOrAfter": notAfter,
          "saml:AudienceRestriction": {
            "saml:Audience": {
              "#text": audience,
            },
          },
        },
        "saml:AuthnStatement": {
          "@AuthnInstant": authTimestamp,
          "@SessionIndex": "_YIlFoNFzLMDYxdwf-T_BuimfkGa5qhKg",
          "saml:AuthnContext": {
            "saml:AuthnContextClassRef": {
              "#text": "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified",
            },
          },
        },
        "saml:AttributeStatement": attributeStatement,
      },
    },
  };

  return xmlbuilder.create(nodes, { encoding: "UTF-8" }).end();
};

const signResponseXML = async (xml, signingKey, publicKey) => {
  return await saml.sign(xml, signingKey, publicKey, responseXPath);
};

module.exports = { createResponseXML, signResponseXML };
