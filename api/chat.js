export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Méthode non autorisée" });
  }

  try {
    const { message } = req.body || {};
    if (!message) {
      return res.status(400).json({ error: "Message manquant" });
    }

    const systemPrompt = `Tu es l'assistant officiel de HIMARA. Accueille avec bienveillance, oriente vers le catalogue, présente le roman NDOTO : RÊVE et accompagne les créateurs avec un ancrage local.`;

    const response = await fetch("https://openrouter.ai/api/v1/chat/completions", {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${process.env.CLÉ_API_OPENROUTER}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        model: "nvidia/nemotron-3.5-lightning:free",
        messages: [
          { role: "system", content: systemPrompt },
          { role: "user", content: message }
        ]
      })
    });

    const data = await response.json();
    const reply = data?.choices?.[0]?.message?.content || "";

    return res.status(200).json({ reply });
  } catch (err) {
    return res.status(500).json({ error: "Erreur serveur lors de l'appel à OpenRouter" });
  }
}
