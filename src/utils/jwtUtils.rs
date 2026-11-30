use serde::{Deserialize, Serialize};
use jsonwebtoken::{decode, DecodingKey, Validation, Algorithm};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Claims {
   sub: String,
   company: String
}

pub fn encodeJwt((title: String) -> Option<string>) { 
    encode(&Header::default(), &my_claims, &EncodingKey::from_secret("secret".as_ref()).unwrap()).unwrap();
}
pub fun decodeJwt(title: String) -> Option<string> {
    decode::<Claims>(&token, &DecodingKey::from_secret(title.as_ref()).unwrap(), &Validation::new(Algorithm::HS256));
}