package com.cosanostra.jwhat;

public class JWTOptions {

	//algorithm used
    private String algorithm;
    //when the token will get expired
    private String expiresIn;
    //you should not come with the token before this time
    private String notBefore;
    //the audience for which the token is for specifically (Google.com is issuer and the gmail can be the audience)
    private String audience;
    //issuer is the one who issued the token (same above example xD)
    private String issuer;
    //unique id
    private String jwtId;
    //subject contains credentials of the user payload username and permissions and all
    private String subject;
    //if set true the token will be issued at the exact time you created you can set it to false
    private boolean noTimestamp;

    public static Builder builder() {
        return new Builder();
    }

    public static class Builder {
        private JWTOptions options = new JWTOptions();

        public Builder algorithm(String algorithm) {
            options.algorithm = algorithm;
            return this;
        }

        public Builder expiresIn(String expiresIn) {
            options.expiresIn = expiresIn;
            return this;
        }

        public Builder notBefore(String notBefore) {
            options.notBefore = notBefore;
            return this;
        }

        public Builder audience(String audience) {
            options.audience = audience;
            return this;
        }

        public Builder issuer(String issuer) {
            options.issuer = issuer;
            return this;
        }

        public Builder jwtId(String jwtId) {
            options.jwtId = jwtId;
            return this;
        }

        public Builder subject(String subject) {
            options.subject = subject;
            return this;
        }

        public Builder noTimestamp(boolean noTimestamp) {
            options.noTimestamp = noTimestamp;
            return this;
        }

        public JWTOptions build() {
            return options;
        }
    }

    public String getAlgorithm() { return algorithm; }
    public String getExpiresIn() { return expiresIn; }
    public String getNotBefore() { return notBefore; }
    public String getAudience() { return audience; }
    public String getIssuer() { return issuer; }
    public String getJwtId() { return jwtId; }
    public String getSubject() { return subject; }
    public boolean isNoTimestamp() { return noTimestamp; }
}