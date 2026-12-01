package ec.espe.products;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestTemplate;

@Service
public class ImageService {

    private static final Path BASE_DIR = Paths.get("/var/data/images");
    private final RestTemplate restTemplate = new RestTemplate();

    public byte[] readImage(String fileName) throws IOException {
        Path target = BASE_DIR.resolve(fileName).normalize();
        if (!target.startsWith(BASE_DIR)) {
            throw new SecurityException("Ruta no permitida");
        }
        return Files.readAllBytes(target);
    }

    public byte[] importFromUrl(String imageUrl) {
        return restTemplate.getForObject(imageUrl, byte[].class);
    }
}
