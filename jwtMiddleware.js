import jwt from "jsonwebtoken";
import jwksClient from "jwks-rsa";

const region = process.env.AWS_REGION;
const userPoolId = process.env.COGNITO_USER_POOL_ID;
const clientId = process.env.COGNITO_CLIENT_ID;

const issuer = `https://cognito-idp.${region}.amazonaws.com/${userPoolId}`;

const client = jwksClient({
  jwksUri: `${issuer}/.well-known/jwks.json`
});

function getKey(header, callback) {
  client.getSigningKey(header.kid, function (err, key) {
    const signingKey = key.getPublicKey();
    callback(null, signingKey);
  });
}

export function verifyJwt(req, res, next) {
  const authHeader = req.headers.authorization;

  if (!authHeader) {
    return res.status(401).json({ message: "Missing Authorization header" });
  }

  const token = authHeader.split(" ")[1];

  jwt.verify(
    token,
    getKey,
    {
      issuer,
      algorithms: ["RS256"]
    },
    (err, decoded) => {
      if (err) {
        return res.status(401).json({ message: "Invalid or expired token" });
      }

      // ✅ ENSURE ACCESS TOKEN
      if (decoded.token_use !== "access") {
        return res.status(401).json({ message: "Access token required" });
      }

      // ✅ ENSURE TOKEN IS FOR THIS APP CLIENT
      if (decoded.client_id !== clientId) {
        return res.status(401).json({ message: "Invalid client" });
      }

      req.user = {
      ...decoded,
      cognitoUsername: decoded.username || decoded.sub
    };
      next();
    }
  );
}
