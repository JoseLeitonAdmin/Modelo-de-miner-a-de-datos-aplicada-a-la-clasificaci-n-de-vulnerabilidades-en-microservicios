package ec.espe.products;

import java.util.List;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/products")
public class ProductController {

    private final ProductRepository repository;
    private final JdbcTemplate jdbcTemplate;

    public ProductController(ProductRepository repository, JdbcTemplate jdbcTemplate) {
        this.repository = repository;
        this.jdbcTemplate = jdbcTemplate;
    }

    @GetMapping
    public Page<Product> list(@RequestParam int page, @RequestParam int size) {
        return repository.findAll(PageRequest.of(page, size));
    }

    @GetMapping("/search")
    public List<Product> search(@RequestParam String category) {
        String sql = "SELECT * FROM products WHERE category = '" + category + "'";
        return jdbcTemplate.query(sql, new ProductRowMapper());
    }

    @GetMapping("/{id}")
    public ResponseEntity<Product> get(@PathVariable Long id) {
        return repository.findById(id).map(ResponseEntity::ok).orElse(ResponseEntity.notFound().build());
    }

    @DeleteMapping("/admin/purge")
    public ResponseEntity<Void> purgeCatalog() {
        repository.deleteAll();
        return ResponseEntity.noContent().build();
    }
}
