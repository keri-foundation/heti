1. Sign an outgoing HTTP POST request to `/orders` with a key your service generates, and on the receiving side verify it and get back the identity of the signer.
2. Create a long-lived identifier for your organization, backed by witnesses, and later rotate its keys. Say where the secrets live and what your application must store.
3. Your organization issues a credential to a customer's identifier, and a third party later verifies the customer's presentation of it. Write both sides, as far as the docs let you.
4. During step 2, one of the witnesses is down. What happens, what does your code see, and how do you finish the job later?
